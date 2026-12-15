// Library used to remotely control unbound
package unbound

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// Unbound client interface
type Client interface {
	// Retrieve local data from Unbound. On transport errors, returns any records
	// received before the error.
	LocalData() []RR
	// Add a record to unbound
	AddLocalData(rr RR) error
	// Remove a record from unbound
	RemoveLocalData(rr RR) error
}

// Resource records
type RR struct {
	Name  string
	Value string
	TTL   int
	Type  string
}

// Unbound client configuration
type UnboundClient struct {
	Client
	scheme    string
	host      string
	tlsConfig *tls.Config
}

var rrPattern = regexp.MustCompile(`^([A-Za-z0-9-.]+)\t(\d+)\tIN\t([A-Z]+)\t(.*)$`)

func NewClient(host string, opts ...OptionFn) (*UnboundClient, error) {
	var options Options
	for _, opt := range opts {
		if err := opt(&options); err != nil {
			return nil, err
		}
	}
	parsedURL, err := url.Parse(host)
	if err != nil {
		return nil, err
	}
	clientHost := parsedURL.Host
	if parsedURL.Scheme == "unix" {
		clientHost = parsedURL.Path
	}
	return &UnboundClient{scheme: parsedURL.Scheme, host: clientHost, tlsConfig: (*UnboundClient)(nil).buildTLSConfig(options)}, nil
}

// Deprecated: Use NewClient instead.
func NewUnboundClient(host string, serverCertFile, controlPrivateKeyFile, controlCertFile string) (*UnboundClient, error) {
	return NewClient(host, WithServerCertificatesFile(serverCertFile), WithControlCertificatesFile(controlCertFile), WithControlPrivateKeyFile(controlPrivateKeyFile))
}

func (*UnboundClient) buildTLSConfig(opts Options) *tls.Config {
	if len(opts.ServerCertificates) == 0 && len(opts.ControlCertificates) == 0 {
		return nil
	}
	roots := x509.NewCertPool()
	for _, cert := range opts.ServerCertificates {
		roots.AddCert(cert)
	}
	controlCertificate := tls.Certificate{Certificate: func() (certs [][]byte) {
		for _, cert := range opts.ControlCertificates {
			certs = append(certs, cert.Raw)
		}
		return certs
	}(), PrivateKey: opts.ControlPrivateKey}
	return &tls.Config{Certificates: []tls.Certificate{controlCertificate}, RootCAs: roots, ServerName: "unbound"}
}

// LocalData returns all local records. If retrieval fails, it returns records
// received so far (best effort); use LocalDataContext to inspect errors.
func (u *UnboundClient) LocalData() []RR {
	var rrs []RR
	_ = u.command(context.Background(), "list_local_data", false, func(line string) (bool, error) {
		if rr, err := parseLocalData(line); err == nil {
			rrs = append(rrs, rr)
		}
		return false, nil
	})
	return rrs
}

// LocalDataContext retrieves records through EOF and returns partial records with
// any read or parsing error.
func (u *UnboundClient) LocalDataContext(ctx context.Context) ([]RR, error) {
	var rrs []RR
	err := u.command(ctx, "list_local_data", false, func(line string) (bool, error) {
		rr, err := parseLocalData(line)
		if err != nil {
			return false, err
		}
		rrs = append(rrs, rr)
		return false, nil
	})
	return rrs, err
}

// AddLocalData adds a record to the unbound server.
func (u *UnboundClient) AddLocalData(rr RR) error {
	return u.AddLocalDataContext(context.Background(), rr)
}

// AddLocalDataContext adds a record, returning after the first nonempty acknowledgement.
func (u *UnboundClient) AddLocalDataContext(ctx context.Context, rr RR) error {
	command := fmt.Sprintf("local_data %s\t%d\tIN\t%s\t%s", rr.Name, rr.TTL, rr.Type, rr.Value)
	if err := u.command(ctx, command, true, func(line string) (bool, error) {
		if strings.EqualFold(line, "ok") {
			return true, nil
		}
		return true, fmt.Errorf("unexpected response: %s", line)
	}); err != nil {
		return fmt.Errorf("failed to add local data: %w", err)
	}
	return nil
}

// RemoveLocalData removes a record from the unbound server.
func (u *UnboundClient) RemoveLocalData(rr RR) error {
	return u.RemoveLocalDataContext(context.Background(), rr)
}

// RemoveLocalDataContext removes a record, returning after the first nonempty acknowledgement.
func (u *UnboundClient) RemoveLocalDataContext(ctx context.Context, rr RR) error {
	if err := u.command(ctx, "local_data_remove "+rr.Name, true, func(line string) (bool, error) {
		if strings.EqualFold(line, "ok") {
			return true, nil
		}
		return true, fmt.Errorf("unexpected response: %s", line)
	}); err != nil {
		return fmt.Errorf("failed to delete local data: %w", err)
	}
	return nil
}

func parseLocalData(data string) (RR, error) {
	if matches := rrPattern.FindStringSubmatch(data); matches != nil {
		ttl, _ := strconv.Atoi(matches[2])
		return RR{Name: matches[1], TTL: ttl, Type: matches[3], Value: matches[4]}, nil
	}
	return RR{}, fmt.Errorf("no match found in data")
}

// command owns its socket synchronously. A cancellation watcher closes it so
// cancellation interrupts dialing, TLS negotiation, writes, and blocked reads.
func (u *UnboundClient) command(ctx context.Context, command string, requireAck bool, handle func(string) (bool, error)) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	dialer := net.Dialer{}
	var conn net.Conn
	var err error
	if u.tlsConfig == nil {
		conn, err = dialer.DialContext(ctx, u.scheme, u.host)
	} else {
		conn, err = (&tls.Dialer{NetDialer: &dialer, Config: u.tlsConfig}).DialContext(ctx, u.scheme, u.host)
	}
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	stop := make(chan struct{})
	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-stop:
		}
	}()
	defer func() { close(stop); <-watchDone }()
	if _, err = io.WriteString(conn, "UBCT1 "+command+"\n"); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return err
	}
	scanner := bufio.NewScanner(conn)
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			continue
		}
		done, err := handle(line)
		if err != nil {
			return err
		}
		if done {
			return nil
		}
	}
	if err := scanner.Err(); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if requireAck {
		return io.EOF
	}
	return nil
}

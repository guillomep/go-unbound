package unbound

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func responseClient(t *testing.T, response string, keepOpen bool) *UnboundClient {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		buf := make([]byte, 4096)
		if _, err := conn.Read(buf); err != nil {
			return
		}
		_, _ = io.WriteString(conn, response)
		if keepOpen {
			_, _ = io.Copy(io.Discard, conn)
		}
	}()
	c, err := NewClient("tcp://" + ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestListCompletionAndLegacyMalformed(t *testing.T) {
	for _, response := range []string{"", "example.org.\t60\tIN\tA\t192.0.2.1\n"} {
		c := responseClient(t, response, false)
		got, err := c.LocalDataContext(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if (response == "" && len(got) != 0) || (response != "" && len(got) != 1) {
			t.Fatalf("unexpected records: %v", got)
		}
	}
	c := responseClient(t, "bad line\nexample.org.\t60\tIN\tA\t192.0.2.1\n", false)
	if got := c.LocalData(); len(got) != 1 {
		t.Fatalf("expected valid record after malformed line: %v", got)
	}
}

func TestMutationReplyLifecycle(t *testing.T) {
	c := responseClient(t, "", false)
	if err := c.AddLocalData(RR{}); !errors.Is(err, io.EOF) {
		t.Fatalf("expected EOF, got %v", err)
	}
	c = responseClient(t, "ok\nextra\n", true)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := c.AddLocalDataContext(ctx, RR{}); err != nil {
		t.Fatal(err)
	}
}

func TestListPartialScanError(t *testing.T) {
	c := responseClient(t, "example.org.\t60\tIN\tA\t192.0.2.1\n"+strings.Repeat("x", 70000)+"\n", false)
	got, err := c.LocalDataContext(context.Background())
	if len(got) != 1 || err == nil {
		t.Fatalf("expected one record and scan error, got %v, %v", got, err)
	}
}

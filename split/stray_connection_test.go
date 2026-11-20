package split

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"log/slog"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// lockedBuffer is a goroutine-safe log sink that tests can poll.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func waitForLog(t *testing.T, logs *lockedBuffer, want string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(logs.String(), want) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for log %q: %s", want, logs.String())
}

// TestSplitStrayConnectionsKeepActivePeer verifies that connections which
// never complete the TLS and split handshakes (for example internet scanners
// probing the split port) do not replace or disconnect the established local
// peer. Previously such a connection cleared the remote's mailbox cache, so
// inbound mail for local users was rejected as a forwarding attempt.
func TestSplitStrayConnectionsKeepActivePeer(t *testing.T) {
	logs := &lockedBuffer{}
	logger := slog.New(slog.NewTextHandler(logs, nil))
	disconnected := make(chan struct{}, 4)
	mailboxLists := make(chan []string, 4)
	server, client := startConfiguredTestSplitPair(t,
		func(context.Context, SendRequest) error { return nil },
		func(context.Context, SendRequest) error { return nil },
		nil,
		func(_ context.Context, username, password string) (bool, error) {
			return username == "ken@thepratts.us" && password == "secret", nil
		},
		nil,
		func(server *Server) {
			server.OnDisconnected = func() { disconnected <- struct{}{} }
			server.OnMailboxList = func(addresses []string) { mailboxLists <- addresses }
		},
		logger,
	)
	if err := client.SendMailboxList([]string{"ken@thepratts.us"}); err != nil {
		t.Fatalf("SendMailboxList() error = %v", err)
	}
	select {
	case got := <-mailboxLists:
		if len(got) != 1 || got[0] != "ken@thepratts.us" {
			t.Fatalf("mailbox list = %v, want [ken@thepratts.us]", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for mailbox list")
	}

	// A plain TCP probe that fails the TLS handshake.
	probe, err := net.Dial("tcp", server.Addr)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = probe.Write([]byte("GET / HTTP/1.0\r\n\r\n"))
	_ = probe.Close()
	waitForLog(t, logs, `msg="split TLS handshake failed"`)

	// A TLS client that completes TLS but fails the split handshake.
	tlsProbe, err := tls.Dial("tcp", server.Addr, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	if err := writeFrame(bufio.NewWriter(tlsProbe), TypeAck, []byte{0, 0, 0, 0}); err != nil {
		t.Fatal(err)
	}
	waitForLog(t, logs, `msg="split expected handshake, got different type"`)
	_ = tlsProbe.Close()

	select {
	case <-disconnected:
		t.Fatalf("stray connection triggered OnDisconnected for the established peer; logs: %s", logs.String())
	case <-time.After(200 * time.Millisecond):
	}
	if !server.HasActiveConnection() {
		t.Fatal("HasActiveConnection() = false after stray connections, want true")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if ok, err := server.Authenticate(ctx, "ken@thepratts.us", "secret"); err != nil || !ok {
		t.Fatalf("Authenticate() after stray connections = %t, %v; want true, nil; logs: %s", ok, err, logs.String())
	}
}

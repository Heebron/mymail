package split

import (
	"context"
	"crypto/tls"
	"io"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestSplitClientRetriesAfterDialTimeout(t *testing.T) {
	previousReconnectInterval, previousDialTimeout := reconnectInterval, dialTimeout
	reconnectInterval = 20 * time.Millisecond
	dialTimeout = 100 * time.Millisecond
	t.Cleanup(func() {
		reconnectInterval = previousReconnectInterval
		dialTimeout = previousDialTimeout
	})

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := listener.Addr().String()
	var accepted atomic.Int32
	var stalledConnsMu sync.Mutex
	var stalledConns []net.Conn
	acceptDone := make(chan struct{})
	go func() {
		defer close(acceptDone)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			stalledConnsMu.Lock()
			stalledConns = append(stalledConns, conn)
			stalledConnsMu.Unlock()
			accepted.Add(1)
		}
	}()
	var stopStalledOnce sync.Once
	stopStalledPeer := func() {
		stopStalledOnce.Do(func() {
			_ = listener.Close()
			<-acceptDone
			stalledConnsMu.Lock()
			defer stalledConnsMu.Unlock()
			for _, conn := range stalledConns {
				_ = conn.Close()
			}
		})
	}
	t.Cleanup(stopStalledPeer)

	clientConnected := make(chan struct{}, 1)
	clientCtx, cancelClient := context.WithCancel(context.Background())
	client := &Client{
		Addr:      addr,
		TLSConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12},
		Logger:    slog.New(slog.NewTextHandler(io.Discard, nil)),
		Version:   "test",
		OnConnected: func() {
			clientConnected <- struct{}{}
		},
	}
	client.Start(clientCtx)
	t.Cleanup(func() {
		cancelClient()
		client.Wait()
	})

	waitForAttempts := func(want int32) bool {
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if accepted.Load() >= want {
				return true
			}
			time.Sleep(5 * time.Millisecond)
		}
		return accepted.Load() >= want
	}
	if !waitForAttempts(2) {
		t.Fatalf("split client made %d connection attempts, want at least 2 after the TLS dial timed out", accepted.Load())
	}
	// Let the second TLS handshake time out too, confirming the peer remains
	// stalled rather than accidentally completing a connection.
	if !waitForAttempts(3) {
		t.Fatalf("split client made %d connection attempts, want at least 3 after repeated TLS timeouts", accepted.Load())
	}

	stopStalledPeer()
	serverReady := make(chan struct{}, 1)
	serverCtx, cancelServer := context.WithCancel(context.Background())
	serverDone := make(chan error, 1)
	serverStopped := false
	server := &Server{
		Addr:      addr,
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{testSplitCertificate(t)}, MinVersion: tls.VersionTLS12},
		Logger:    slog.New(slog.NewTextHandler(io.Discard, nil)),
		Version:   "test",
		Deliver:   func(context.Context, SendRequest) error { return nil },
		OnReady: func() {
			serverReady <- struct{}{}
		},
	}
	go func() { serverDone <- server.ListenAndServe(serverCtx) }()
	t.Cleanup(func() {
		cancelServer()
		if serverStopped {
			return
		}
		select {
		case err := <-serverDone:
			serverStopped = true
			if err != nil {
				t.Errorf("split server stopped with error: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("split server did not stop")
		}
	})
	select {
	case <-serverReady:
	case err := <-serverDone:
		serverStopped = true
		t.Fatalf("split server stopped before ready: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for split server")
	}

	select {
	case <-clientConnected:
	case <-time.After(5 * time.Second):
		t.Fatal("split client did not connect after the remote server restarted")
	}
}
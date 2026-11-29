package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"testing"
	"time"
)

func setupTempHome(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("USERPROFILE", dir)
	return dir
}

func forceNonTTYStdin(t *testing.T) {
	t.Helper()
	orig := os.Stdin
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe for stdin: %v", err)
	}
	_ = w.Close()
	os.Stdin = r
	t.Cleanup(func() {
		os.Stdin = orig
		_ = r.Close()
	})
}

func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	orig := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe for stdout: %v", err)
	}
	os.Stdout = w

	var buf bytes.Buffer
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(&buf, r)
		close(done)
	}()

	defer func() {
		_ = w.Close()
		os.Stdout = orig
		<-done
		_ = r.Close()
	}()

	fn()
	_ = w.Close()
	os.Stdout = orig
	<-done
	return buf.String()
}

func reserveFreePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve free port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func waitForTCPReady(t *testing.T, addr string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", addr, 150*time.Millisecond)
		if err == nil {
			_ = c.Close()
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for TCP listener %s", addr)
}

func waitForSingleServiceOnline(t *testing.T, serverAddr, token string, useTLS bool, timeout time.Duration) ServiceInfo {
	t.Helper()
	scheme := "http"
	if useTLS {
		scheme = "https"
	}
	client := &http.Client{
		Timeout: 2 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
	deadline := time.Now().Add(timeout)
	urlStr := fmt.Sprintf("%s://%s/status?token=%s", scheme, serverAddr, token)
	for time.Now().Before(deadline) {
		resp, err := client.Get(urlStr)
		if err == nil {
			var statusResp StatusResponse
			decErr := json.NewDecoder(resp.Body).Decode(&statusResp)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK && decErr == nil && len(statusResp.Services) == 1 {
				return statusResp.Services[0]
			}
		}
		time.Sleep(30 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for single online service on %s", serverAddr)
	return ServiceInfo{}
}

func waitForServiceOnline(t *testing.T, serverAddr, token, serviceName string, useTLS bool, timeout time.Duration) {
	t.Helper()
	scheme := "http"
	if useTLS {
		scheme = "https"
	}
	client := &http.Client{
		Timeout: 2 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
	deadline := time.Now().Add(timeout)
	urlStr := fmt.Sprintf("%s://%s/status?token=%s", scheme, serverAddr, token)
	for time.Now().Before(deadline) {
		resp, err := client.Get(urlStr)
		if err == nil {
			var statusResp StatusResponse
			decErr := json.NewDecoder(resp.Body).Decode(&statusResp)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK && decErr == nil {
				for _, s := range statusResp.Services {
					if s.Name == serviceName {
						return
					}
				}
			}
		}
		time.Sleep(30 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for service %q on %s", serviceName, serverAddr)
}

func waitForServiceOffline(t *testing.T, serverAddr, token, serviceName string, useTLS bool, timeout time.Duration) {
	t.Helper()
	scheme := "http"
	if useTLS {
		scheme = "https"
	}
	client := &http.Client{
		Timeout: 2 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
	deadline := time.Now().Add(timeout)
	urlStr := fmt.Sprintf("%s://%s/status?token=%s", scheme, serverAddr, token)
	for time.Now().Before(deadline) {
		resp, err := client.Get(urlStr)
		if err == nil {
			var statusResp StatusResponse
			decErr := json.NewDecoder(resp.Body).Decode(&statusResp)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK && decErr == nil {
				found := false
				for _, s := range statusResp.Services {
					if s.Name == serviceName {
						found = true
						break
					}
				}
				if !found {
					return
				}
			}
		}
		time.Sleep(30 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for service %q to go offline on %s", serviceName, serverAddr)
}

type runningServer struct {
	addr   string
	port   int
	token  string
	cancel context.CancelFunc
	done   chan error
}

func startTestServer(t *testing.T, token string) *runningServer {
	t.Helper()
	port := reserveFreePort(t)
	return startTestServerOnPort(t, port, token)
}

func startTestServerOnPort(t *testing.T, port int, token string) *runningServer {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- RunServer(ctx, ServerOptions{
			Port:  strconv.Itoa(port),
			Token: token,
		})
	}()

	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case err := <-done:
			cancel()
			t.Fatalf("RunServer exited early: %v", err)
		default:
		}
		c, err := net.DialTimeout("tcp", addr, 150*time.Millisecond)
		if err == nil {
			_ = c.Close()
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	rs := &runningServer{
		addr:   addr,
		port:   port,
		token:  token,
		cancel: cancel,
		done:   done,
	}
	t.Cleanup(func() {
		rs.stop(t)
	})
	return rs
}

func (r *runningServer) stop(t *testing.T) {
	t.Helper()
	r.cancel()
	select {
	case err := <-r.done:
		if err != nil && !errors.Is(err, context.Canceled) {
			t.Errorf("server exited with unexpected error: %v", err)
		}
	case <-time.After(6 * time.Second):
		t.Errorf("timed out waiting for server %s to stop", r.addr)
	}
}

func startTCPEchoServer(t *testing.T) (addr string, port int, closeFn func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo server: %v", err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	closeOnce := sync.Once{}
	stop := func() {
		closeOnce.Do(func() {
			_ = ln.Close()
			wg.Wait()
		})
	}
	t.Cleanup(stop)
	tcpAddr := ln.Addr().(*net.TCPAddr)
	return tcpAddr.String(), tcpAddr.Port, stop
}

// startTLSBlockingProxy listens on a local TCP port and forwards connections to targetAddr,
// EXCEPT if the first byte is 0x16 (TLS ClientHello), it immediately closes the connection.
func startTLSBlockingProxy(t *testing.T, targetAddr string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tls-blocking proxy: %v", err)
	}
	var (
		wg     sync.WaitGroup
		mu     sync.Mutex
		conns  = make(map[net.Conn]struct{})
		closed bool
	)
	track := func(c net.Conn) bool {
		mu.Lock()
		defer mu.Unlock()
		if closed {
			return false
		}
		conns[c] = struct{}{}
		return true
	}
	untrack := func(c net.Conn) {
		mu.Lock()
		delete(conns, c)
		mu.Unlock()
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			clientConn, err := ln.Accept()
			if err != nil {
				return
			}
			if !track(clientConn) {
				_ = clientConn.Close()
				return
			}
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				defer func() {
					untrack(c)
					_ = c.Close()
				}()
				var b [1]byte
				if _, err := io.ReadFull(c, b[:]); err != nil {
					return
				}
				if b[0] == 0x16 {
					// Block TLS ClientHello immediately.
					return
				}
				up, err := net.DialTimeout("tcp", targetAddr, 3*time.Second)
				if err != nil {
					return
				}
				if !track(up) {
					_ = up.Close()
					return
				}
				defer func() {
					untrack(up)
					_ = up.Close()
				}()
				if _, err := up.Write(b[:]); err != nil {
					return
				}
				var copyWG sync.WaitGroup
				copyWG.Add(2)
				go func() {
					defer copyWG.Done()
					_, _ = io.Copy(up, c)
					_ = up.Close()
				}()
				go func() {
					defer copyWG.Done()
					_, _ = io.Copy(c, up)
					_ = c.Close()
				}()
				copyWG.Wait()
			}(clientConn)
		}
	}()
	t.Cleanup(func() {
		mu.Lock()
		closed = true
		for c := range conns {
			_ = c.Close()
		}
		mu.Unlock()
		_ = ln.Close()
		wg.Wait()
	})
	return ln.Addr().String()
}

func spawnAndExitDeadPID(t *testing.T) int {
	t.Helper()
	// Run the current test binary with no matching tests so it exits immediately with code 0.
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start helper child process: %v", err)
	}
	pid := cmd.Process.Pid
	if err := cmd.Wait(); err != nil {
		t.Fatalf("wait helper child process: %v", err)
	}
	return pid
}

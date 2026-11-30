package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func TestE2ETunnelBidirectionalIntegrityWSSAndWS(t *testing.T) {
	cases := []struct {
		name      string
		transport string
		wantCache string
	}{
		// wss_auto: auto-detect prefers b1 raw TCP now that b1 works.
		{name: "wss_auto", transport: "", wantCache: "tcp"},
		{name: "ws_override", transport: "ws", wantCache: ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			setupTempHome(t)
			forceNonTTYStdin(t)

			const token = "e2e-integrity-token"
			rs := startTestServer(t, token)
			echoAddr, _, stopEcho := startTCPEchoServer(t)
			defer stopEcho()

			if _, err := ConfigureServer(rs.addr, token, true, true); err != nil {
				t.Fatalf("ConfigureServer: %v", err)
			}

			expCtx, expCancel := context.WithCancel(context.Background())
			expDone := make(chan error, 1)
			expArgs := []string{echoAddr}
			if tc.transport != "" {
				expArgs = append([]string{"--transport", tc.transport}, expArgs...)
			}
			go func() {
				expDone <- RunExpose(expCtx, expArgs)
			}()
			defer func() {
				expCancel()
				if err := <-expDone; err != nil {
					t.Errorf("RunExpose exit err: %v", err)
				}
			}()

			svc := waitForSingleServiceOnline(t, rs.addr, token, tc.transport == "", 8*time.Second)
			if !strings.Contains(svc.Name, "-") || svc.Name == "default" {
				t.Fatalf("expected auto-generated service name, got %q", svc.Name)
			}

			usePort := reserveFreePort(t)
			useAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(usePort))
			useCtx, useCancel := context.WithCancel(context.Background())
			useDone := make(chan error, 1)
			useArgs := []string{strconv.Itoa(usePort)}
			if tc.transport != "" {
				useArgs = append([]string{"--transport", tc.transport}, useArgs...)
			}
			go func() {
				useDone <- RunUse(useCtx, useArgs)
			}()
			defer func() {
				useCancel()
				if err := <-useDone; err != nil {
					t.Errorf("RunUse exit err: %v", err)
				}
			}()

			waitForTCPReady(t, useAddr, 8*time.Second)

			conn, err := net.DialTimeout("tcp", useAddr, 3*time.Second)
			if err != nil {
				t.Fatalf("dial useAddr %s: %v", useAddr, err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(15 * time.Second))

			// 256 KiB payload covering all byte values 0x00..0xFF.
			payload := make([]byte, 256*1024)
			for i := range payload {
				payload[i] = byte(i)
			}

			readBuf := make([]byte, len(payload))
			readErrCh := make(chan error, 1)
			go func() {
				_, rerr := io.ReadFull(conn, readBuf)
				readErrCh <- rerr
			}()

			// Write in chunks to exercise multiple WS binary frames.
			for off := 0; off < len(payload); {
				end := off + 4096
				if end > len(payload) {
					end = len(payload)
				}
				n, werr := conn.Write(payload[off:end])
				if werr != nil {
					t.Fatalf("write payload chunk at %d: %v", off, werr)
				}
				off += n
			}

			if rerr := <-readErrCh; rerr != nil {
				t.Fatalf("ReadFull echoed payload: %v", rerr)
			}
			if !bytes.Equal(readBuf, payload) {
				t.Fatalf("echoed payload corrupted (%d bytes)", len(readBuf))
			}

			// Second roundtrip on same connection.
			msg2 := []byte("second-roundtrip-check")
			if _, err := conn.Write(msg2); err != nil {
				t.Fatalf("write msg2: %v", err)
			}
			got2 := make([]byte, len(msg2))
			if _, err := io.ReadFull(conn, got2); err != nil {
				t.Fatalf("read msg2: %v", err)
			}
			if !bytes.Equal(got2, msg2) {
				t.Fatalf("got2 = %q, want %q", got2, msg2)
			}

			cfg, err := LoadConfig()
			if err != nil {
				t.Fatalf("LoadConfig: %v", err)
			}
			if got := GetCachedTransport(cfg, KindTCP); got != tc.wantCache {
				t.Fatalf("cached tcp transport = %q, want %q", got, tc.wantCache)
			}
		})
	}
}

func TestE2ETunnelMultipleConcurrentConnections(t *testing.T) {
	setupTempHome(t)
	forceNonTTYStdin(t)

	const token = "e2e-concurrent-token"
	rs := startTestServer(t, token)
	echoAddr, _, stopEcho := startTCPEchoServer(t)
	defer stopEcho()

	if _, err := ConfigureServer(rs.addr, token, true, true); err != nil {
		t.Fatalf("ConfigureServer: %v", err)
	}

	expCtx, expCancel := context.WithCancel(context.Background())
	expDone := make(chan error, 1)
	go func() {
		expDone <- RunExpose(expCtx, []string{echoAddr})
	}()
	defer func() {
		expCancel()
		<-expDone
	}()
	waitForSingleServiceOnline(t, rs.addr, token, true, 8*time.Second)

	usePort := reserveFreePort(t)
	useAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(usePort))
	useCtx, useCancel := context.WithCancel(context.Background())
	useDone := make(chan error, 1)
	go func() {
		useDone <- RunUse(useCtx, []string{strconv.Itoa(usePort)})
	}()
	defer func() {
		useCancel()
		<-useDone
	}()
	waitForTCPReady(t, useAddr, 8*time.Second)

	const numClients = 12
	const numRounds = 5
	var wg sync.WaitGroup
	errs := make(chan error, numClients)

	for c := 0; c < numClients; c++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			conn, err := net.DialTimeout("tcp", useAddr, 5*time.Second)
			if err != nil {
				errs <- fmt.Errorf("client %d dial: %w", id, err)
				return
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(15 * time.Second))

			for r := 0; r < numRounds; r++ {
				msg := []byte(fmt.Sprintf("client-%02d-round-%02d-\x00\xff-data|", id, r))
				if _, err := conn.Write(msg); err != nil {
					errs <- fmt.Errorf("client %d round %d write: %w", id, r, err)
					return
				}
				got := make([]byte, len(msg))
				if _, err := io.ReadFull(conn, got); err != nil {
					errs <- fmt.Errorf("client %d round %d read: %w", id, r, err)
					return
				}
				if !bytes.Equal(got, msg) {
					errs <- fmt.Errorf("client %d round %d mismatch: got %q want %q", id, r, got, msg)
					return
				}
			}
		}(c)
	}

	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
}

func TestE2ETunnelSymmetricCloseBothEnds(t *testing.T) {
	setupTempHome(t)
	forceNonTTYStdin(t)

	const token = "e2e-symclose-token"
	rs := startTestServer(t, token)

	// Custom target TCP server:
	// - If first 6 bytes == "CLIENT", replies "ACK" and waits until peer closes, then signals clientClosedCh.
	// - If first 6 bytes == "SERVER", writes 16 KiB payload and immediately closes connection.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen custom target: %v", err)
	}
	defer ln.Close()

	clientClosedCh := make(chan error, 1)
	targetPayload := bytes.Repeat([]byte("SRV_CLOSE_DATA_"), 1024)

	var srvWG sync.WaitGroup
	srvWG.Add(1)
	go func() {
		defer srvWG.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			srvWG.Add(1)
			go func(conn net.Conn) {
				defer srvWG.Done()
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
				hdr := make([]byte, 6)
				if _, err := io.ReadFull(conn, hdr); err != nil {
					return
				}
				switch string(hdr) {
				case "CLIENT":
					if _, err := conn.Write([]byte("ACK")); err != nil {
						clientClosedCh <- err
						return
					}
					buf := make([]byte, 16)
					_, rerr := conn.Read(buf)
					clientClosedCh <- rerr
				case "SERVER":
					_, _ = conn.Write(targetPayload)
					// Immediately close on return.
				}
			}(c)
		}
	}()
	defer func() {
		_ = ln.Close()
		srvWG.Wait()
	}()

	if _, err := ConfigureServer(rs.addr, token, true, true); err != nil {
		t.Fatalf("ConfigureServer: %v", err)
	}

	expCtx, expCancel := context.WithCancel(context.Background())
	expDone := make(chan error, 1)
	go func() {
		expDone <- RunExpose(expCtx, []string{ln.Addr().String()})
	}()
	defer func() {
		expCancel()
		<-expDone
	}()
	waitForSingleServiceOnline(t, rs.addr, token, true, 8*time.Second)

	usePort := reserveFreePort(t)
	useAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(usePort))
	useCtx, useCancel := context.WithCancel(context.Background())
	useDone := make(chan error, 1)
	go func() {
		useDone <- RunUse(useCtx, []string{strconv.Itoa(usePort)})
	}()
	defer func() {
		useCancel()
		<-useDone
	}()
	waitForTCPReady(t, useAddr, 8*time.Second)

	// Case 1: Client closes -> target server observes EOF cleanly.
	c1, err := net.DialTimeout("tcp", useAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial c1: %v", err)
	}
	_ = c1.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c1.Write([]byte("CLIENT")); err != nil {
		t.Fatalf("c1 write: %v", err)
	}
	ack := make([]byte, 3)
	if _, err := io.ReadFull(c1, ack); err != nil || string(ack) != "ACK" {
		t.Fatalf("c1 read ack = (%q, %v)", ack, err)
	}
	_ = c1.Close()

	select {
	case rerr := <-clientClosedCh:
		if !errors.Is(rerr, io.EOF) {
			t.Fatalf("target server read after client close = %v, want io.EOF", rerr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for target server to observe client close")
	}

	// Case 2: Target closes immediately after writing -> client reads full payload then EOF.
	c2, err := net.DialTimeout("tcp", useAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial c2: %v", err)
	}
	defer c2.Close()
	_ = c2.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c2.Write([]byte("SERVER")); err != nil {
		t.Fatalf("c2 write: %v", err)
	}
	got, err := io.ReadAll(c2)
	if err != nil {
		t.Fatalf("c2 ReadAll: %v", err)
	}
	if !bytes.Equal(got, targetPayload) {
		t.Fatalf("c2 payload len=%d, want %d", len(got), len(targetPayload))
	}
}

func TestE2EExposeReconnectAfterServerRestart(t *testing.T) {
	setupTempHome(t)
	forceNonTTYStdin(t)

	const token = "e2e-reconnect-token"
	serverPort := reserveFreePort(t)
	serverAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(serverPort))

	// First server instance.
	ctx1, cancel1 := context.WithCancel(context.Background())
	done1 := make(chan error, 1)
	go func() {
		done1 <- RunServer(ctx1, ServerOptions{Port: strconv.Itoa(serverPort), Token: token})
	}()
	waitForTCPReady(t, serverAddr, 5*time.Second)

	echoAddr, _, stopEcho := startTCPEchoServer(t)
	defer stopEcho()

	if _, err := ConfigureServer(serverAddr, token, true, true); err != nil {
		t.Fatalf("ConfigureServer: %v", err)
	}

	expCtx, expCancel := context.WithCancel(context.Background())
	expDone := make(chan error, 1)
	go func() {
		expDone <- RunExpose(expCtx, []string{echoAddr})
	}()
	defer func() {
		expCancel()
		<-expDone
	}()
	svc := waitForSingleServiceOnline(t, serverAddr, token, true, 8*time.Second)

	usePort := reserveFreePort(t)
	useAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(usePort))
	useCtx, useCancel := context.WithCancel(context.Background())
	useDone := make(chan error, 1)
	go func() {
		useDone <- RunUse(useCtx, []string{strconv.Itoa(usePort)})
	}()
	defer func() {
		useCancel()
		<-useDone
	}()
	waitForTCPReady(t, useAddr, 8*time.Second)

	// Verify initial connection works.
	c1, err := net.DialTimeout("tcp", useAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("initial dial: %v", err)
	}
	_ = c1.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c1.Write([]byte("before-restart")); err != nil {
		t.Fatalf("c1 write: %v", err)
	}
	b1 := make([]byte, len("before-restart"))
	if _, err := io.ReadFull(c1, b1); err != nil {
		t.Fatalf("c1 read: %v", err)
	}
	_ = c1.Close()

	// Stop server 1 -> drops expose control WS.
	cancel1()
	if err := <-done1; err != nil && !errors.Is(err, context.Canceled) {
		t.Fatalf("server1 err: %v", err)
	}

	// Start server 2 on the SAME port with the SAME token.
	ctx2, cancel2 := context.WithCancel(context.Background())
	done2 := make(chan error, 1)
	go func() {
		done2 <- RunServer(ctx2, ServerOptions{Port: strconv.Itoa(serverPort), Token: token})
	}()
	defer func() {
		cancel2()
		<-done2
	}()
	waitForTCPReady(t, serverAddr, 5*time.Second)

	// expose waits exposeReconnectDelay (3s) then re-registers the same service name.
	waitForServiceOnline(t, serverAddr, token, svc.Name, true, 12*time.Second)

	// Verify tunnel works again through the already-running RunUse!
	c2, err := net.DialTimeout("tcp", useAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("post-reconnect dial: %v", err)
	}
	defer c2.Close()
	_ = c2.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c2.Write([]byte("after-reconnect")); err != nil {
		t.Fatalf("c2 write: %v", err)
	}
	b2 := make([]byte, len("after-reconnect"))
	if _, err := io.ReadFull(c2, b2); err != nil {
		t.Fatalf("c2 read: %v", err)
	}
	if string(b2) != "after-reconnect" {
		t.Fatalf("got %q, want after-reconnect", b2)
	}
}

func TestE2EPendingBridgeTimeout(t *testing.T) {
	const token = "pending-timeout-token"
	rs := startTestServer(t, token)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	adapter := wsAdapter{useTLS: true}

	// Register a raw /expose client that reads OpOpen but deliberately NEVER dials /data.
	qExp := url.Values{}
	qExp.Set("service", "stuck")
	qExp.Set("port", "9999")
	qExp.Set("token", token)
	ctrl, err := adapter.DialEndpoint(ctx, rs.addr, "/expose", qExp)
	if err != nil {
		t.Fatalf("DialEndpoint /expose: %v", err)
	}
	defer ctrl.Close()

	welcome, err := ctrl.ReadCtrl()
	if err != nil || welcome.Op != OpWelcome {
		t.Fatalf("unexpected welcome: %+v err=%v", welcome, err)
	}

	start := time.Now()
	useStream, err := adapter.DialUseStream(ctx, rs.addr, "stuck", token)
	if err != nil {
		t.Fatalf("DialUseStream: %v", err)
	}
	defer useStream.Close()

	openMsg, err := ctrl.ReadCtrl()
	if err != nil || openMsg.Op != OpOpen || openMsg.ConnID == "" {
		t.Fatalf("expected OpOpen with conn_id, got %+v err=%v", openMsg, err)
	}

	// Wait for server's BridgeWaitTimeout (10s) to close userWS.
	buf := make([]byte, 16)
	_, readErr := useStream.Read(buf)
	elapsed := time.Since(start)
	if readErr == nil {
		t.Fatal("expected userWS Read to fail after pending bridge timeout")
	}
	if elapsed < 8*time.Second {
		t.Fatalf("userWS closed too early (%v), expected ~%v BridgeWaitTimeout", elapsed, BridgeWaitTimeout)
	}

	// A late /data?conn_id=... after timeout must be closed immediately by server.
	qData := url.Values{}
	qData.Set("conn_id", openMsg.ConnID)
	qData.Set("token", token)
	lateData, err := adapter.DialStream(ctx, rs.addr, "/data", qData)
	if err == nil {
		defer lateData.Close()
		if _, err := lateData.Read(buf); err == nil {
			t.Fatal("expected late /data stream for expired conn_id to be closed by server")
		}
	}
}

func TestE2EUseRejectsOccupiedPort(t *testing.T) {
	setupTempHome(t)
	forceNonTTYStdin(t)

	const token = "busy-port-token"
	rs := startTestServer(t, token)
	// Start local echo server on 127.0.0.1:<echoPort>.
	// Because the echo server itself binds 127.0.0.1:<echoPort>, calling `morphtun use` without
	// an explicit port attempts to bind the same source_port on 127.0.0.1 and must fail with
	// an occupied-port error and alternative-port suggestion!
	echoAddr, echoPort, stopEcho := startTCPEchoServer(t)
	defer stopEcho()

	if _, err := ConfigureServer(rs.addr, token, true, true); err != nil {
		t.Fatalf("ConfigureServer: %v", err)
	}

	expCtx, expCancel := context.WithCancel(context.Background())
	expDone := make(chan error, 1)
	go func() {
		expDone <- RunExpose(expCtx, []string{echoAddr})
	}()
	defer func() {
		expCancel()
		<-expDone
	}()
	waitForSingleServiceOnline(t, rs.addr, token, true, 8*time.Second)

	err := RunUse(context.Background(), nil)
	if err == nil {
		t.Fatalf("expected RunUse on occupied source port %d to fail", echoPort)
	}
	msg := err.Error()
	wantAlt := fmt.Sprintf("morphtun use %d", echoPort+1)
	if echoPort == 65535 {
		wantAlt = fmt.Sprintf("morphtun use %d", echoPort-1)
	}
	if !strings.Contains(msg, "already be in use") || !strings.Contains(msg, wantAlt) {
		t.Fatalf("expected occupied-port error with alternative port hint (%q), got: %q", wantAlt, msg)
	}
}

func TestE2EUseRetriesThreeTimesWhenServiceOfflineThenExits(t *testing.T) {
	home := setupTempHome(t)
	forceNonTTYStdin(t)

	const token = "retry-exit-token"
	rs := startTestServer(t, token)
	echoAddr, _, stopEcho := startTCPEchoServer(t)
	defer stopEcho()

	if _, err := ConfigureServer(rs.addr, token, true, true); err != nil {
		t.Fatalf("ConfigureServer: %v", err)
	}

	expCtx, expCancel := context.WithCancel(context.Background())
	expDone := make(chan error, 1)
	go func() {
		expDone <- RunExpose(expCtx, []string{echoAddr})
	}()
	svc := waitForSingleServiceOnline(t, rs.addr, token, true, 8*time.Second)

	usePort := reserveFreePort(t)
	useAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(usePort))
	useCtx, useCancel := context.WithCancel(context.Background())
	defer useCancel()
	useDone := make(chan error, 1)
	go func() {
		useDone <- RunUse(useCtx, []string{strconv.Itoa(usePort)})
	}()
	waitForTCPReady(t, useAddr, 8*time.Second)

	sessPath := filepath.Join(home, ".morphtun", fmt.Sprintf("use-%d.json", os.Getpid()))
	if _, err := os.Stat(sessPath); err != nil {
		t.Fatalf("expected use session file %s to exist: %v", sessPath, err)
	}

	// Stop expose and wait until server removes service.
	expCancel()
	<-expDone
	waitForServiceOffline(t, rs.addr, token, svc.Name, true, 5*time.Second)

	// Trigger a local connection while service is offline.
	start := time.Now()
	c, err := net.DialTimeout("tcp", useAddr, 3*time.Second)
	if err == nil {
		_ = c.Close()
	}

	select {
	case useErr := <-useDone:
		elapsed := time.Since(start)
		if !errors.Is(useErr, ErrServiceOffline) {
			t.Fatalf("RunUse exited with %v, want ErrServiceOffline", useErr)
		}
		if !strings.Contains(useErr.Error(), "after 3 retries") {
			t.Fatalf("expected 3-retry message, got %v", useErr)
		}
		if elapsed < 2*time.Second {
			t.Fatalf("RunUse exited too fast (%v) without 3x 1s retries", elapsed)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for RunUse to exit after 3 offline retries")
	}

	// Verify use-<pid>.json was cleaned up on exit.
	if _, err := os.Stat(sessPath); !os.IsNotExist(err) {
		t.Fatalf("use session file %s still exists after RunUse exit", sessPath)
	}
}

func TestE2EUseRecoversWhenServiceReturnsDuringRetries(t *testing.T) {
	setupTempHome(t)
	forceNonTTYStdin(t)

	const token = "retry-recover-token"
	rs := startTestServer(t, token)
	echoAddr, _, stopEcho := startTCPEchoServer(t)
	defer stopEcho()

	if _, err := ConfigureServer(rs.addr, token, true, true); err != nil {
		t.Fatalf("ConfigureServer: %v", err)
	}

	expCtx1, expCancel1 := context.WithCancel(context.Background())
	expDone1 := make(chan error, 1)
	go func() {
		expDone1 <- RunExpose(expCtx1, []string{echoAddr})
	}()
	svc := waitForSingleServiceOnline(t, rs.addr, token, true, 8*time.Second)

	usePort := reserveFreePort(t)
	useAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(usePort))
	useCtx, useCancel := context.WithCancel(context.Background())
	useDone := make(chan error, 1)
	go func() {
		useDone <- RunUse(useCtx, []string{strconv.Itoa(usePort)})
	}()
	defer func() {
		useCancel()
		<-useDone
	}()
	waitForTCPReady(t, useAddr, 8*time.Second)

	// Take expose offline.
	expCancel1()
	<-expDone1
	waitForServiceOffline(t, rs.addr, token, svc.Name, true, 5*time.Second)

	// Client connects while offline; ~400ms later bring the same service back online (before 3s retry budget ends).
	clientConn, err := net.DialTimeout("tcp", useAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial useAddr during brief offline: %v", err)
	}
	defer clientConn.Close()
	_ = clientConn.SetDeadline(time.Now().Add(8 * time.Second))

	time.Sleep(400 * time.Millisecond)
	expCtx2, expCancel2 := context.WithCancel(context.Background())
	expDone2 := make(chan error, 1)
	go func() {
		expDone2 <- RunExpose(expCtx2, []string{svc.Name, echoAddr})
	}()
	defer func() {
		expCancel2()
		<-expDone2
	}()

	// Connection should succeed after retry finds the service online again.
	if _, err := clientConn.Write([]byte("recovered")); err != nil {
		t.Fatalf("write after recovery: %v", err)
	}
	got := make([]byte, len("recovered"))
	if _, err := io.ReadFull(clientConn, got); err != nil {
		t.Fatalf("read after recovery: %v", err)
	}
	if string(got) != "recovered" {
		t.Fatalf("got %q, want recovered", got)
	}
}

func TestE2EExposeExitsPromptlyOnControlErrorWithOpenBridge(t *testing.T) {
	setupTempHome(t)
	forceNonTTYStdin(t)

	const token = "expose-ctrl-err-token"

	// Local target service that accepts TCP connections and holds them open until peer closes.
	targetLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen target: %v", err)
	}
	defer targetLn.Close()
	targetConnAccepted := make(chan struct{})
	targetConnClosed := make(chan struct{})
	go func() {
		c, err := targetLn.Accept()
		if err != nil {
			return
		}
		close(targetConnAccepted)
		defer c.Close()
		buf := make([]byte, 32)
		for {
			if _, err := c.Read(buf); err != nil {
				close(targetConnClosed)
				return
			}
		}
	}()

	// Fake relay server: accepts /expose, sends welcome + OpOpen, holds /data open,
	// then sends OpError "unauthorized" on /expose control channel.
	dataConnected := make(chan struct{})
	var fakeMu sync.Mutex
	var fakeDataWS *SafeWS
	var fakeCtrlWS *SafeWS
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}

	mux := http.NewServeMux()
	mux.HandleFunc("/status", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"services":[]}`))
	})
	mux.HandleFunc("/expose", func(w http.ResponseWriter, r *http.Request) {
		c, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		sws := NewSafeWS(c)
		fakeMu.Lock()
		fakeCtrlWS = sws
		fakeMu.Unlock()
		defer sws.Close()

		_ = sws.WriteCtrl(CtrlMsg{Op: OpWelcome, Service: "default"})
		_ = sws.WriteCtrl(CtrlMsg{Op: OpOpen, ConnID: "cid-1", Service: "default"})

		<-dataConnected
		<-targetConnAccepted
		_ = sws.WriteCtrl(CtrlMsg{Op: OpError, Error: "unauthorized"})
		_, _ = sws.ReadCtrl()
	})
	mux.HandleFunc("/data", func(w http.ResponseWriter, r *http.Request) {
		c, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		sws := NewSafeWS(c)
		if r.URL.Query().Get("conn_id") != "cid-1" {
			_ = sws.Close()
			return
		}
		fakeMu.Lock()
		fakeDataWS = sws
		fakeMu.Unlock()
		close(dataConnected)
		buf := make([]byte, 32)
		for {
			if _, err := sws.Read(buf); err != nil {
				_ = sws.Close()
				return
			}
		}
	})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen fake server: %v", err)
	}
	httpSrv := &http.Server{Handler: mux}
	go func() { _ = httpSrv.Serve(ln) }()
	defer func() {
		fakeMu.Lock()
		if fakeCtrlWS != nil {
			_ = fakeCtrlWS.Close()
		}
		if fakeDataWS != nil {
			_ = fakeDataWS.Close()
		}
		fakeMu.Unlock()
		_ = httpSrv.Close()
	}()

	serverAddr := ln.Addr().String()
	if _, err := ConfigureServer(serverAddr, token, true, true); err != nil {
		t.Fatalf("ConfigureServer: %v", err)
	}

	expCtx, expCancel := context.WithCancel(context.Background())
	defer expCancel()
	expDone := make(chan error, 1)
	go func() {
		expDone <- RunExpose(expCtx, []string{"--transport", "ws", targetLn.Addr().String()})
	}()

	select {
	case err := <-expDone:
		if !errors.Is(err, ErrUnauthorized) {
			t.Fatalf("RunExpose err = %v, want ErrUnauthorized", err)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("RunExpose hung in dataWG.Wait() instead of cancelling open bridge")
	}

	select {
	case <-targetConnClosed:
	case <-time.After(2 * time.Second):
		t.Fatal("expected local bridged target connection to be closed when RunExpose exited")
	}
}

func TestE2ETwoServicesSameSourcePortDisambiguatedByName(t *testing.T) {
	setupTempHome(t)
	forceNonTTYStdin(t)

	const token = "e2e-ambiguous-port-token"
	rs := startTestServer(t, token)

	startTaggedServer := func(tag string) (string, func()) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen tagged %s: %v", tag, err)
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
					buf := make([]byte, 64)
					n, err := conn.Read(buf)
					if err == nil && n > 0 {
						_, _ = conn.Write(append([]byte(tag+":"), buf[:n]...))
					}
				}(c)
			}
		}()
		return ln.Addr().String(), func() {
			_ = ln.Close()
			wg.Wait()
		}
	}

	addrA, stopA := startTaggedServer("A")
	defer stopA()
	addrB, stopB := startTaggedServer("B")
	defer stopB()

	if _, err := ConfigureServer(rs.addr, token, true, true); err != nil {
		t.Fatalf("ConfigureServer: %v", err)
	}

	// Simulate two hosts behind different NATs each exposing local port 25565 (same source_port on server).
	adapter := wsAdapter{useTLS: true}
	runRawExpose := func(name, target string) context.CancelFunc {
		ctx, cancel := context.WithCancel(context.Background())
		q := url.Values{}
		q.Set("service", name)
		q.Set("port", "25565")
		q.Set("token", token)
		ctrl, err := adapter.DialEndpoint(ctx, rs.addr, "/expose", q)
		if err != nil {
			t.Fatalf("DialEndpoint %s: %v", name, err)
		}
		welcome, err := ctrl.ReadCtrl()
		if err != nil || welcome.Op != OpWelcome {
			t.Fatalf("welcome %s: %+v err=%v", name, welcome, err)
		}
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = runExposeControlSession(ctx, ctrl, func() TransportAdapter { return adapter }, nil, "", &Config{Server: rs.addr, Token: token}, KindTCP, target, &wg)
		}()
		t.Cleanup(func() {
			cancel()
			_ = ctrl.Close()
			wg.Wait()
		})
		return cancel
	}

	runRawExpose("alpha", addrA)
	runRawExpose("beta", addrB)
	waitForServiceOnline(t, rs.addr, token, "alpha", true, 8*time.Second)
	waitForServiceOnline(t, rs.addr, token, "beta", true, 8*time.Second)

	// 1. Passing only port 25565 must fail with ErrAmbiguousPort.
	err := RunUse(context.Background(), []string{"25565"})
	if !errors.Is(err, ErrAmbiguousPort) {
		t.Fatalf("RunUse(25565) err = %v, want ErrAmbiguousPort", err)
	}

	// 2. Disambiguating by explicit name routes cleanly to each backend.
	p1 := reserveFreePort(t)
	u1Addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(p1))
	ctx1, cancel1 := context.WithCancel(context.Background())
	done1 := make(chan error, 1)
	go func() { done1 <- RunUse(ctx1, []string{"alpha", strconv.Itoa(p1)}) }()
	defer func() { cancel1(); <-done1 }()
	waitForTCPReady(t, u1Addr, 8*time.Second)

	p2 := reserveFreePort(t)
	u2Addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(p2))
	ctx2, cancel2 := context.WithCancel(context.Background())
	done2 := make(chan error, 1)
	go func() { done2 <- RunUse(ctx2, []string{"beta", strconv.Itoa(p2)}) }()
	defer func() { cancel2(); <-done2 }()
	waitForTCPReady(t, u2Addr, 8*time.Second)

	checkReply := func(addr, want string) {
		c, err := net.DialTimeout("tcp", addr, 3*time.Second)
		if err != nil {
			t.Fatalf("dial %s: %v", addr, err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := c.Write([]byte("hi")); err != nil {
			t.Fatalf("write %s: %v", addr, err)
		}
		got, err := io.ReadAll(c)
		if err != nil {
			t.Fatalf("read %s: %v", addr, err)
		}
		if string(got) != want {
			t.Fatalf("reply from %s = %q, want %q", addr, got, want)
		}
	}

	checkReply(u1Addr, "A:hi")
	checkReply(u2Addr, "B:hi")
}

func runE2EEchoIntegrity(t *testing.T, transport string, deadline time.Duration) {
	t.Helper()
	setupTempHome(t)
	forceNonTTYStdin(t)

	const token = "e2e-integrity-token"
	rs := startTestServer(t, token)
	echoAddr, _, stopEcho := startTCPEchoServer(t)
	defer stopEcho()

	if _, err := ConfigureServer(rs.addr, token, true, true); err != nil {
		t.Fatalf("ConfigureServer: %v", err)
	}

	expCtx, expCancel := context.WithCancel(context.Background())
	expDone := make(chan error, 1)
	go func() {
		expDone <- RunExpose(expCtx, []string{"--transport", transport, echoAddr})
	}()
	defer func() {
		expCancel()
		<-expDone
	}()

	waitForSingleServiceOnline(t, rs.addr, token, false, 8*time.Second)

	usePort := reserveFreePort(t)
	useAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(usePort))
	useCtx, useCancel := context.WithCancel(context.Background())
	useDone := make(chan error, 1)
	go func() {
		useDone <- RunUse(useCtx, []string{"--transport", transport, strconv.Itoa(usePort)})
	}()
	defer func() {
		useCancel()
		<-useDone
	}()

	waitForTCPReady(t, useAddr, 8*time.Second)

	conn, err := net.DialTimeout("tcp", useAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial useAddr %s: %v", useAddr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(deadline))

	payload := make([]byte, 256*1024)
	for i := range payload {
		payload[i] = byte(i)
	}

	readBuf := make([]byte, len(payload))
	readErrCh := make(chan error, 1)
	go func() {
		_, rerr := io.ReadFull(conn, readBuf)
		readErrCh <- rerr
	}()

	for off := 0; off < len(payload); {
		end := off + 4096
		if end > len(payload) {
			end = len(payload)
		}
		n, werr := conn.Write(payload[off:end])
		if werr != nil {
			t.Fatalf("write payload chunk at %d: %v", off, werr)
		}
		off += n
	}

	if rerr := <-readErrCh; rerr != nil {
		t.Fatalf("ReadFull echoed payload: %v", rerr)
	}
	if !bytes.Equal(readBuf, payload) {
		t.Fatalf("echoed payload corrupted (%d bytes)", len(readBuf))
	}
}

func TestE2ETunnelB1RawTCPIntegrity(t *testing.T) {
	runE2EEchoIntegrity(t, "tcp", 15*time.Second)
}

func TestE2ETunnelB3HTTPLongPollIntegrity(t *testing.T) {
	for _, tr := range []string{"http", "https"} {
		t.Run(tr, func(t *testing.T) {
			runE2EEchoIntegrity(t, tr, 30*time.Second)
		})
	}
}

func TestE2ECrossTierExposeB1UseB2(t *testing.T) {
	setupTempHome(t)
	forceNonTTYStdin(t)

	const token = "e2e-cross-tier-token"
	rs := startTestServer(t, token)
	echoAddr, _, stopEcho := startTCPEchoServer(t)
	defer stopEcho()

	if _, err := ConfigureServer(rs.addr, token, true, true); err != nil {
		t.Fatalf("ConfigureServer: %v", err)
	}

	// Expose via b1 (raw TCP).
	expCtx, expCancel := context.WithCancel(context.Background())
	expDone := make(chan error, 1)
	go func() {
		expDone <- RunExpose(expCtx, []string{"--transport", "tcp", echoAddr})
	}()
	defer func() {
		expCancel()
		<-expDone
	}()

	waitForSingleServiceOnline(t, rs.addr, token, false, 8*time.Second)

	// Use via b2 (WebSocket plain).
	usePort := reserveFreePort(t)
	useAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(usePort))
	useCtx, useCancel := context.WithCancel(context.Background())
	useDone := make(chan error, 1)
	go func() {
		useDone <- RunUse(useCtx, []string{"--transport", "ws", strconv.Itoa(usePort)})
	}()
	defer func() {
		useCancel()
		<-useDone
	}()

	waitForTCPReady(t, useAddr, 8*time.Second)

	conn, err := net.DialTimeout("tcp", useAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial useAddr %s: %v", useAddr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	msg := []byte("cross-tier-roundtrip")
	if _, err := conn.Write(msg); err != nil {
		t.Fatalf("write: %v", err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("got %q, want %q", got, msg)
	}
}

func startUDPTunnelPair(t *testing.T, exposeTransport, useTransport, targetAddr string) (serverAddr, useAddr string) {
	t.Helper()
	setupTempHome(t)
	forceNonTTYStdin(t)

	const token = "e2e-udp-token"
	rs := startTestServer(t, token)

	if _, err := ConfigureServer(rs.addr, token, true, true); err != nil {
		t.Fatalf("ConfigureServer: %v", err)
	}

	expCtx, expCancel := context.WithCancel(context.Background())
	expDone := make(chan error, 1)
	expArgs := []string{"--udp"}
	if exposeTransport != "" {
		expArgs = append(expArgs, "--transport", exposeTransport)
	}
	expArgs = append(expArgs, targetAddr)
	go func() {
		expDone <- RunExpose(expCtx, expArgs)
	}()
	t.Cleanup(func() {
		expCancel()
		if err := <-expDone; err != nil {
			t.Errorf("RunExpose exit err: %v", err)
		}
	})

	useTLSStatus := exposeTransport == "" || exposeTransport == "wss" || exposeTransport == "https"
	svc := waitForSingleServiceOnline(t, rs.addr, token, useTLSStatus, 10*time.Second)
	if svc.Kind != KindUDP {
		t.Fatalf("expected service kind %q, got %q", KindUDP, svc.Kind)
	}

	usePort := reserveFreePort(t)
	useAddr = net.JoinHostPort("127.0.0.1", strconv.Itoa(usePort))
	useCtx, useCancel := context.WithCancel(context.Background())
	useDone := make(chan error, 1)
	var useArgs []string
	if useTransport != "" {
		useArgs = append(useArgs, "--transport", useTransport)
	}
	useArgs = append(useArgs, strconv.Itoa(usePort))
	go func() {
		useDone <- RunUse(useCtx, useArgs)
	}()
	t.Cleanup(func() {
		useCancel()
		if err := <-useDone; err != nil {
			t.Errorf("RunUse exit err: %v", err)
		}
	})

	waitForUDPEchoReady(t, useAddr, 10*time.Second)
	return rs.addr, useAddr
}

func TestE2EUDPTunnelAllTiers(t *testing.T) {
	cases := []struct {
		name      string
		transport string
		wantCache string
		deadline  time.Duration
	}{
		{name: "b1_auto", transport: "", wantCache: "udp", deadline: 10 * time.Second},
		{name: "b1_udp", transport: "udp", wantCache: "", deadline: 10 * time.Second},
		{name: "b2_wss", transport: "wss", wantCache: "", deadline: 10 * time.Second},
		{name: "b2_ws", transport: "ws", wantCache: "", deadline: 10 * time.Second},
		{name: "b3_http", transport: "http", wantCache: "", deadline: 20 * time.Second},
		{name: "b3_https", transport: "https", wantCache: "", deadline: 20 * time.Second},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			echoAddr, _, stopEcho := startUDPEchoServer(t)
			defer stopEcho()

			_, useAddr := startUDPTunnelPair(t, tc.transport, tc.transport, echoAddr)

			conn, err := net.DialTimeout("udp", useAddr, 3*time.Second)
			if err != nil {
				t.Fatalf("dial udp %s: %v", useAddr, err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(tc.deadline))

			payload1 := make([]byte, 1200)
			for i := range payload1 {
				payload1[i] = byte(i)
			}
			if _, err := conn.Write(payload1); err != nil {
				t.Fatalf("write payload1: %v", err)
			}
			buf := make([]byte, 2048)
			n, err := conn.Read(buf)
			if err != nil {
				t.Fatalf("read payload1: %v", err)
			}
			if !bytes.Equal(buf[:n], payload1) {
				t.Fatalf("payload1 mismatch: got %d bytes, want %d bytes", n, len(payload1))
			}

			payload2 := []byte("second-udp-datagram-\x00\xff")
			if _, err := conn.Write(payload2); err != nil {
				t.Fatalf("write payload2: %v", err)
			}
			n, err = conn.Read(buf)
			if err != nil {
				t.Fatalf("read payload2: %v", err)
			}
			if !bytes.Equal(buf[:n], payload2) {
				t.Fatalf("payload2 = %q, want %q", buf[:n], payload2)
			}

			cfg, err := LoadConfig()
			if err != nil {
				t.Fatalf("LoadConfig: %v", err)
			}
			if got := GetCachedTransport(cfg, KindUDP); got != tc.wantCache {
				t.Fatalf("cached udp transport = %q, want %q", got, tc.wantCache)
			}
		})
	}
}

func TestE2EUDPCrossTier(t *testing.T) {
	cases := []struct {
		name            string
		exposeTransport string
		useTransport    string
		deadline        time.Duration
	}{
		{name: "expose_udp_use_ws", exposeTransport: "udp", useTransport: "ws", deadline: 10 * time.Second},
		{name: "expose_http_use_udp", exposeTransport: "http", useTransport: "udp", deadline: 20 * time.Second},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			echoAddr, _, stopEcho := startUDPEchoServer(t)
			defer stopEcho()

			_, useAddr := startUDPTunnelPair(t, tc.exposeTransport, tc.useTransport, echoAddr)

			conn, err := net.DialTimeout("udp", useAddr, 3*time.Second)
			if err != nil {
				t.Fatalf("dial udp %s: %v", useAddr, err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(tc.deadline))

			for i := 0; i < 3; i++ {
				msg := []byte(fmt.Sprintf("cross-tier-%s-%d-\x00\xff", tc.name, i))
				if _, err := conn.Write(msg); err != nil {
					t.Fatalf("round %d write: %v", i, err)
				}
				buf := make([]byte, 1024)
				n, err := conn.Read(buf)
				if err != nil {
					t.Fatalf("round %d read: %v", i, err)
				}
				if !bytes.Equal(buf[:n], msg) {
					t.Fatalf("round %d got %q, want %q", i, buf[:n], msg)
				}
			}
		})
	}
}

func TestE2EUDPDatagramBoundaryPreserved(t *testing.T) {
	for _, tr := range []string{"udp", "ws", "http"} {
		t.Run(tr, func(t *testing.T) {
			echoAddr, _, stopEcho := startUDPEchoServer(t)
			defer stopEcho()

			_, useAddr := startUDPTunnelPair(t, tr, tr, echoAddr)

			conn, err := net.DialTimeout("udp", useAddr, 3*time.Second)
			if err != nil {
				t.Fatalf("dial udp %s: %v", useAddr, err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(15 * time.Second))

			pkt1 := []byte("BOUNDARY-FIRST-PACKET")
			pkt2 := []byte("BOUNDARY-SECOND-PACKET-LONGER-PAYLOAD")

			// Send two datagrams immediately back-to-back with no delay.
			if _, err := conn.Write(pkt1); err != nil {
				t.Fatalf("write pkt1: %v", err)
			}
			if _, err := conn.Write(pkt2); err != nil {
				t.Fatalf("write pkt2: %v", err)
			}

			// Large read buffer would absorb both packets if framing had coalesced them.
			buf := make([]byte, 4096)
			n1, err := conn.Read(buf)
			if err != nil {
				t.Fatalf("read first datagram: %v", err)
			}
			got1 := append([]byte(nil), buf[:n1]...)

			n2, err := conn.Read(buf)
			if err != nil {
				t.Fatalf("read second datagram: %v", err)
			}
			got2 := append([]byte(nil), buf[:n2]...)

			// Assert exact individual boundaries (not coalesced into a single read).
			if bytes.Equal(got1, pkt1) && bytes.Equal(got2, pkt2) {
				return
			}
			if bytes.Equal(got1, pkt2) && bytes.Equal(got2, pkt1) {
				return
			}
			t.Fatalf("datagram boundary not preserved: got1=%q (%dB) got2=%q (%dB), want %q and %q",
				got1, len(got1), got2, len(got2), pkt1, pkt2)
		})
	}
}

func TestE2EUDPTwoConcurrentClientsSameUsePort(t *testing.T) {
	for _, tr := range []string{"udp", "ws"} {
		t.Run(tr, func(t *testing.T) {
			pc, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("listen tagged udp target: %v", err)
			}
			var srvWG sync.WaitGroup
			srvWG.Add(1)
			go func() {
				defer srvWG.Done()
				buf := make([]byte, 4096)
				for {
					n, peer, err := pc.ReadFrom(buf)
					if err != nil {
						return
					}
					reply := append([]byte(peer.String()+"|"), buf[:n]...)
					_, _ = pc.WriteTo(reply, peer)
				}
			}()
			t.Cleanup(func() {
				_ = pc.Close()
				srvWG.Wait()
			})

			_, useAddr := startUDPTunnelPair(t, tr, tr, pc.LocalAddr().String())

			const rounds = 10
			peers := make([]string, 2)
			errs := make(chan error, 2)
			var wg sync.WaitGroup

			for clientIdx := 0; clientIdx < 2; clientIdx++ {
				wg.Add(1)
				go func(id int) {
					defer wg.Done()
					conn, err := net.DialTimeout("udp", useAddr, 3*time.Second)
					if err != nil {
						errs <- fmt.Errorf("client %d dial: %w", id, err)
						return
					}
					defer conn.Close()
					_ = conn.SetDeadline(time.Now().Add(15 * time.Second))

					buf := make([]byte, 4096)
					var seenPeer string
					for r := 0; r < rounds; r++ {
						payload := fmt.Sprintf("client-%d-round-%d", id, r)
						if _, err := conn.Write([]byte(payload)); err != nil {
							errs <- fmt.Errorf("client %d round %d write: %w", id, r, err)
							return
						}
						n, err := conn.Read(buf)
						if err != nil {
							errs <- fmt.Errorf("client %d round %d read: %w", id, r, err)
							return
						}
						parts := strings.SplitN(string(buf[:n]), "|", 2)
						if len(parts) != 2 {
							errs <- fmt.Errorf("client %d round %d invalid reply %q", id, r, string(buf[:n]))
							return
						}
						if parts[1] != payload {
							errs <- fmt.Errorf("client %d round %d payload mismatch: got %q want %q", id, r, parts[1], payload)
							return
						}
						if seenPeer == "" {
							seenPeer = parts[0]
						} else if parts[0] != seenPeer {
							errs <- fmt.Errorf("client %d round %d peer changed from %q to %q", id, r, seenPeer, parts[0])
							return
						}
					}
					peers[id] = seenPeer
				}(clientIdx)
			}

			wg.Wait()
			close(errs)
			for err := range errs {
				t.Fatal(err)
			}
			if peers[0] == "" || peers[1] == "" || peers[0] == peers[1] {
				t.Fatalf("expected two distinct backend UDP sessions on same use port, got peer0=%q peer1=%q", peers[0], peers[1])
			}
		})
	}
}

func TestE2EUDPUseImmediateShutdownOnCancel(t *testing.T) {
	for _, tr := range []string{"udp", "ws"} {
		t.Run(tr, func(t *testing.T) {
			setupTempHome(t)
			forceNonTTYStdin(t)

			const token = "e2e-udp-shutdown-token"
			rs := startTestServer(t, token)
			echoAddr, _, stopEcho := startUDPEchoServer(t)
			defer stopEcho()

			if _, err := ConfigureServer(rs.addr, token, true, true); err != nil {
				t.Fatalf("ConfigureServer: %v", err)
			}

			expCtx, expCancel := context.WithCancel(context.Background())
			expDone := make(chan error, 1)
			go func() {
				expDone <- RunExpose(expCtx, []string{"--udp", "--transport", tr, echoAddr})
			}()
			defer func() {
				expCancel()
				<-expDone
			}()

			waitForSingleServiceOnline(t, rs.addr, token, false, 8*time.Second)

			usePort := reserveFreePort(t)
			useAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(usePort))
			useCtx, useCancel := context.WithCancel(context.Background())
			useDone := make(chan error, 1)
			go func() {
				useDone <- RunUse(useCtx, []string{"--transport", tr, strconv.Itoa(usePort)})
			}()

			waitForUDPEchoReady(t, useAddr, 8*time.Second)

			conn, err := net.DialTimeout("udp", useAddr, 2*time.Second)
			if err != nil {
				t.Fatalf("dial udp %s: %v", useAddr, err)
			}
			_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
			if _, err := conn.Write([]byte("keep-session-parked")); err != nil {
				_ = conn.Close()
				t.Fatalf("write: %v", err)
			}
			buf := make([]byte, 256)
			if _, err := conn.Read(buf); err != nil {
				_ = conn.Close()
				t.Fatalf("read echo: %v", err)
			}
			_ = conn.Close()

			useCancel()
			select {
			case err := <-useDone:
				if err != nil {
					t.Fatalf("RunUse exit err = %v", err)
				}
			case <-time.After(2 * time.Second):
				t.Fatalf("RunUse(%s) hung >2s waiting for active udpUseSession shutdown", tr)
			}
		})
	}
}

func TestE2EExposeCachedUDPBlockedReResolvesToWS(t *testing.T) {
	setupTempHome(t)
	forceNonTTYStdin(t)

	const token = "e2e-expose-udp-reresolve-token"
	rs := startTestServer(t, token)
	proxyAddr := startUDPBlockedProxy(t, rs.addr)
	echoAddr, _, stopEcho := startUDPEchoServer(t)
	defer stopEcho()

	cfg, err := ConfigureServer(proxyAddr, token, true, true)
	if err != nil {
		t.Fatalf("ConfigureServer: %v", err)
	}
	if err := SetCachedTransport(cfg, KindUDP, "udp"); err != nil {
		t.Fatalf("SetCachedTransport: %v", err)
	}

	expCtx, expCancel := context.WithCancel(context.Background())
	expDone := make(chan error, 1)
	go func() {
		expDone <- RunExpose(expCtx, []string{"--udp", echoAddr})
	}()
	defer func() {
		expCancel()
		if err := <-expDone; err != nil {
			t.Errorf("RunExpose exit err: %v", err)
		}
	}()

	waitForSingleServiceOnline(t, rs.addr, token, false, 8*time.Second)

	usePort := reserveFreePort(t)
	useAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(usePort))
	useCtx, useCancel := context.WithCancel(context.Background())
	useDone := make(chan error, 1)
	go func() {
		useDone <- RunUse(useCtx, []string{"--transport", "wss", strconv.Itoa(usePort)})
	}()
	defer func() {
		useCancel()
		if err := <-useDone; err != nil {
			t.Errorf("RunUse exit err: %v", err)
		}
	}()

	// Wait until local UDP socket for use is bound, then send a datagram to trigger expose /data fallback.
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if active, _ := ListActiveUseSessions(); len(active) > 0 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)

	targetUDP, err := net.ResolveUDPAddr("udp", useAddr)
	if err != nil {
		t.Fatalf("ResolveUDPAddr %s: %v", useAddr, err)
	}
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket client: %v", err)
	}
	defer pc.Close()

	var got []byte
	want := []byte("cached-udp-fallback-ok")
	buf := make([]byte, 512)
	for time.Now().Before(deadline) {
		if _, err := pc.WriteTo(want, targetUDP); err == nil {
			_ = pc.SetReadDeadline(time.Now().Add(6 * time.Second))
			if n, _, rerr := pc.ReadFrom(buf); rerr == nil && n > 0 {
				got = append([]byte(nil), buf[:n]...)
				break
			}
		}
		time.Sleep(150 * time.Millisecond)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("echoed payload = %q, want %q", got, want)
	}

	reloaded, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cached := GetCachedTransport(reloaded, KindUDP); cached != "ws(s):tls" {
		t.Fatalf("cached udp transport after expose fallback = %q, want ws(s):tls", cached)
	}
}

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func TestServerSinglePortParallelWSSAndWSAndStatus(t *testing.T) {
	const token = "server-parallel-token"
	rs := startTestServer(t, token)

	wssAdapter := wsAdapter{useTLS: true}
	wsAdapterPlain := wsAdapter{useTLS: false}

	// 1. Both HTTPS and HTTP GET /status work on the same TCP port.
	svcsTLS, err := wssAdapter.FetchStatus(context.Background(), rs.addr, token)
	if err != nil {
		t.Fatalf("HTTPS FetchStatus: %v", err)
	}
	if len(svcsTLS) != 0 {
		t.Fatalf("expected 0 services initially via HTTPS, got %d", len(svcsTLS))
	}

	svcsPlain, err := wsAdapterPlain.FetchStatus(context.Background(), rs.addr, token)
	if err != nil {
		t.Fatalf("HTTP FetchStatus: %v", err)
	}
	if len(svcsPlain) != 0 {
		t.Fatalf("expected 0 services initially via HTTP, got %d", len(svcsPlain))
	}

	// Verify /status JSON body matches ARCHITECTURE.md envelope {"services": [...]}.
	rawResp, err := http.Get(fmt.Sprintf("http://%s/status?token=%s", rs.addr, token))
	if err != nil {
		t.Fatalf("raw GET /status: %v", err)
	}
	rawBody, err := io.ReadAll(rawResp.Body)
	_ = rawResp.Body.Close()
	if err != nil {
		t.Fatalf("read raw /status body: %v", err)
	}
	if !strings.Contains(string(rawBody), `"services"`) {
		t.Fatalf("GET /status JSON missing \"services\" wrapper: %s", string(rawBody))
	}

	// Verify TLS actually presented a valid self-signed ECDSA cert.
	tlsConn, err := tls.Dial("tcp", rs.addr, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatalf("tls.Dial(%s): %v", rs.addr, err)
	}
	certs := tlsConn.ConnectionState().PeerCertificates
	_ = tlsConn.Close()
	if len(certs) == 0 || certs[0].Subject.CommonName != "morphtun" {
		t.Fatalf("unexpected self-signed cert: %+v", certs)
	}

	// 2. Simultaneously run an expose control + /data over wss:// and a /use client over ws:// on the SAME port.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	qExp := url.Values{}
	qExp.Set("service", "mixed")
	qExp.Set("port", "9001")
	qExp.Set("token", token)
	ctrl, err := wssAdapter.DialEndpoint(ctx, rs.addr, "/expose", qExp)
	if err != nil {
		t.Fatalf("wss DialEndpoint /expose: %v", err)
	}
	defer ctrl.Close()

	welcome, err := ctrl.ReadCtrl()
	if err != nil || welcome.Op != OpWelcome || welcome.Service != "mixed" {
		t.Fatalf("unexpected welcome over wss: msg=%+v err=%v", welcome, err)
	}

	// Duplicate service name over ws:// must receive OpError.
	dupCtrl, err := wsAdapterPlain.DialEndpoint(ctx, rs.addr, "/expose", qExp)
	if err != nil {
		t.Fatalf("ws DialEndpoint duplicate /expose: %v", err)
	}
	dupMsg, err := dupCtrl.ReadCtrl()
	_ = dupCtrl.Close()
	if err != nil || dupMsg.Op != OpError || !strings.Contains(dupMsg.Error, "already exists") {
		t.Fatalf("expected OpError already exists, got msg=%+v err=%v", dupMsg, err)
	}

	// Verify /status over HTTP now lists "mixed".
	svcsPlain, err = wsAdapterPlain.FetchStatus(ctx, rs.addr, token)
	if err != nil || len(svcsPlain) != 1 || svcsPlain[0].Name != "mixed" || svcsPlain[0].SourcePort != 9001 {
		t.Fatalf("HTTP FetchStatus after register = (%+v, %v)", svcsPlain, err)
	}

	// Open /use over plain ws:// while expose handles OpOpen and dials /data over wss://.
	openErrCh := make(chan error, 1)
	go func() {
		msg, err := ctrl.ReadCtrl()
		if err != nil {
			openErrCh <- err
			return
		}
		if msg.Op != OpOpen || msg.ConnID == "" {
			openErrCh <- fmt.Errorf("expected OpOpen, got %+v", msg)
			return
		}
		qData := url.Values{}
		qData.Set("conn_id", msg.ConnID)
		qData.Set("token", token)
		dataStream, err := wssAdapter.DialStream(ctx, rs.addr, "/data", qData)
		if err != nil {
			openErrCh <- err
			return
		}
		defer dataStream.Close()

		buf := make([]byte, 64)
		n, err := dataStream.Read(buf)
		if err != nil {
			openErrCh <- err
			return
		}
		_, err = dataStream.Write(append([]byte("pong:"), buf[:n]...))
		openErrCh <- err
	}()

	useStream, err := wsAdapterPlain.DialUseStream(ctx, rs.addr, "mixed", token)
	if err != nil {
		t.Fatalf("ws DialUseStream: %v", err)
	}
	defer useStream.Close()

	if _, err := useStream.Write([]byte("ping")); err != nil {
		t.Fatalf("useStream.Write: %v", err)
	}
	reply := make([]byte, 64)
	n, err := useStream.Read(reply)
	if err != nil {
		t.Fatalf("useStream.Read: %v", err)
	}
	if string(reply[:n]) != "pong:ping" {
		t.Fatalf("got %q, want %q", string(reply[:n]), "pong:ping")
	}
	if err := <-openErrCh; err != nil {
		t.Fatalf("expose data handler err: %v", err)
	}
}

func TestServerRejectsUnauthorized401AllEndpoints(t *testing.T) {
	const goodToken = "valid-secret-token"
	rs := startTestServer(t, goodToken)

	httpClient := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
	wsDialerPlain := &websocket.Dialer{HandshakeTimeout: 3 * time.Second}
	wsDialerTLS := &websocket.Dialer{
		HandshakeTimeout: 3 * time.Second,
		TLSClientConfig:  &tls.Config{InsecureSkipVerify: true},
	}

	badTokens := []string{"", "wrong-token", goodToken + "x"}

	for _, useTLS := range []bool{false, true} {
		httpScheme := "http"
		wsScheme := "ws"
		dialer := wsDialerPlain
		if useTLS {
			httpScheme = "https"
			wsScheme = "wss"
			dialer = wsDialerTLS
		}

		for _, tok := range badTokens {
			u := fmt.Sprintf("%s://%s/status", httpScheme, rs.addr)
			if tok != "" {
				u += "?token=" + url.QueryEscape(tok)
			}
			resp, err := httpClient.Get(u)
			if err != nil {
				t.Fatalf("GET %s: %v", u, err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("GET %s status = %d, want 401", u, resp.StatusCode)
			}
		}

		endpoints := []string{
			"/expose?service=s1&port=1234",
			"/use?service=s1",
			"/data?conn_id=abc",
		}
		for _, ep := range endpoints {
			for _, tok := range badTokens {
				u := fmt.Sprintf("%s://%s%s", wsScheme, rs.addr, ep)
				if tok != "" {
					u += "&token=" + url.QueryEscape(tok)
				}
				conn, resp, err := dialer.Dial(u, nil)
				if conn != nil {
					_ = conn.Close()
				}
				if resp != nil && resp.Body != nil {
					_ = resp.Body.Close()
				}
				if err == nil {
					t.Fatalf("WS %s unexpectedly succeeded without valid token", u)
				}
				if resp == nil || resp.StatusCode != http.StatusUnauthorized {
					status := 0
					if resp != nil {
						status = resp.StatusCode
					}
					t.Fatalf("WS %s status = %d (err=%v), want 401", u, status, err)
				}
			}
		}

		postResp, err := httpClient.Post(fmt.Sprintf("%s://%s/status?token=%s", httpScheme, rs.addr, goodToken), "text/plain", nil)
		if err != nil {
			t.Fatalf("POST /status: %v", err)
		}
		_ = postResp.Body.Close()
		if postResp.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("POST /status status = %d, want 405", postResp.StatusCode)
		}

		notFoundResp, err := httpClient.Get(fmt.Sprintf("%s://%s/nonexistent?token=%s", httpScheme, rs.addr, goodToken))
		if err != nil {
			t.Fatalf("GET /nonexistent: %v", err)
		}
		_ = notFoundResp.Body.Close()
		if notFoundResp.StatusCode != http.StatusNotFound {
			t.Fatalf("GET /nonexistent status = %d, want 404", notFoundResp.StatusCode)
		}
	}
}

func TestServerAutoGeneratesAndEnforcesTokenWhenEmpty(t *testing.T) {
	port := reserveFreePort(t)
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))

	origStdout := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	os.Stdout = w
	t.Cleanup(func() {
		os.Stdout = origStdout
		_ = w.Close()
		_ = r.Close()
	})

	tokenCh := make(chan string, 1)
	go func() {
		scanner := bufio.NewScanner(r)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if strings.HasPrefix(line, "Generated token:") {
				tok := strings.TrimSpace(strings.TrimPrefix(line, "Generated token:"))
				tokenCh <- tok
				// Drain remaining output so server never blocks on stdout write.
				_, _ = io.Copy(io.Discard, r)
				return
			}
		}
		close(tokenCh)
	}()

	ctx, cancel := context.WithCancel(context.Background())
	serverDone := make(chan error, 1)
	go func() {
		serverDone <- RunServer(ctx, ServerOptions{
			Port:  strconv.Itoa(port),
			Token: "",
		})
	}()
	var serverErr error
	var waitOnce sync.Once
	waitServer := func() error {
		waitOnce.Do(func() {
			cancel()
			serverErr = <-serverDone
		})
		return serverErr
	}
	t.Cleanup(func() {
		_ = waitServer()
	})

	var genToken string
	select {
	case tok, ok := <-tokenCh:
		if !ok || tok == "" {
			t.Fatal("did not receive Generated token line")
		}
		genToken = tok
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for Generated token output")
	}

	// Restore stdout early now that server is listening.
	_ = w.Close()
	os.Stdout = origStdout

	if len(genToken) != 32 {
		t.Fatalf("expected 32-char hex auto-generated token, got %q (len=%d)", genToken, len(genToken))
	}
	if _, err := hex.DecodeString(genToken); err != nil {
		t.Fatalf("auto-generated token %q is not valid hex: %v", genToken, err)
	}

	waitForTCPReady(t, addr, 5*time.Second)

	// Reject wrong token, accept generated token.
	if _, err := (wsAdapter{useTLS: true}).FetchStatus(context.Background(), addr, "wrong"); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("FetchStatus with wrong token err = %v, want ErrUnauthorized", err)
	}
	svcs, err := (wsAdapter{useTLS: true}).FetchStatus(context.Background(), addr, genToken)
	if err != nil {
		t.Fatalf("FetchStatus with generated token: %v", err)
	}
	if len(svcs) != 0 {
		t.Fatalf("expected 0 services, got %d", len(svcs))
	}

	if err := waitServer(); err != nil && !errors.Is(err, context.Canceled) {
		t.Fatalf("RunServer exit err: %v", err)
	}
}

func TestServerResolvePortPrecedence(t *testing.T) {
	t.Setenv("SERVER_PORT", "19001")
	t.Setenv("PORT", "19002")

	if p, err := resolveServerPort("19000"); err != nil || p != 19000 {
		t.Fatalf("flag port = (%d, %v), want 19000", p, err)
	}
	if p, err := resolveServerPort(""); err != nil || p != 19001 {
		t.Fatalf("SERVER_PORT = (%d, %v), want 19001", p, err)
	}

	t.Setenv("SERVER_PORT", "")
	if p, err := resolveServerPort(""); err != nil || p != 19002 {
		t.Fatalf("PORT = (%d, %v), want 19002", p, err)
	}

	t.Setenv("PORT", "")
	if p, err := resolveServerPort(""); err != nil || p != 8080 {
		t.Fatalf("default port = (%d, %v), want 8080", p, err)
	}

	if _, err := resolveServerPort("notaport"); err == nil {
		t.Fatal("expected error for invalid port")
	}
}

func TestServerPeekMuxRejectsUnknownProtocolByte(t *testing.T) {
	rs := startTestServer(t, "tok")
	for _, payload := range [][]byte{
		{0x01, 0x02, 0x03},
		{0x89, 'B', 'A', 'D'},
	} {
		conn, err := net.DialTimeout("tcp", rs.addr, 2*time.Second)
		if err != nil {
			t.Fatalf("dial server: %v", err)
		}
		if _, err := conn.Write(payload); err != nil {
			_ = conn.Close()
			t.Fatalf("write %x: %v", payload, err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		var buf [8]byte
		_, err = conn.Read(buf[:])
		_ = conn.Close()
		if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
			if err == nil || strings.Contains(err.Error(), "timeout") {
				t.Fatalf("expected immediate server close on %x, got err=%v", payload, err)
			}
		}
	}
}

func TestServerPendingSlotCancelDrainsDeliveredWS(t *testing.T) {
	const token = "pending-race-token"
	srv := newTunnelServer(context.Background(), token)
	defer srv.closeAll()

	// Spin up an httptest server to produce real SafeWS pairs.
	wsServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		up := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
		c, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		for {
			if _, _, err := c.ReadMessage(); err != nil {
				_ = c.Close()
				return
			}
		}
	}))
	defer wsServer.Close()

	wsURL := "ws" + strings.TrimPrefix(wsServer.URL, "http")

	for i := 0; i < 25; i++ {
		c, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
		if err != nil {
			t.Fatalf("dial ws: %v", err)
		}
		dataWS := NewSafeWS(c)
		if !srv.trackConn(dataWS) {
			_ = dataWS.Close()
			t.Fatal("trackWS returned false")
		}

		connID := fmt.Sprintf("conn-%d", i)
		slot := newPendingSlot()
		srv.mu.Lock()
		srv.pending[connID] = slot
		srv.mu.Unlock()

		// Simulate handleData popping slot from pending before deliver, racing with handleUse cleanup.
		srv.mu.Lock()
		popped, ok := srv.pending[connID]
		if ok {
			delete(srv.pending, connID)
		}
		srv.mu.Unlock()
		if !ok {
			t.Fatal("expected slot in pending")
		}

		if popped.deliver(dataWS) {
			// Simulate handleUse cleanup when failPending finds connID already removed.
			srv.failPending(connID)
			if ws := slot.cancel(); ws != nil {
				srv.untrackConn(ws)
				_ = ws.Close()
			}
		}

		select {
		case <-dataWS.Done():
		case <-time.After(2 * time.Second):
			t.Fatalf("iteration %d: dataWS was not closed", i)
		}
	}

	srv.mu.Lock()
	activeCount := len(srv.activeConns)
	pendingCount := len(srv.pending)
	srv.mu.Unlock()
	if activeCount != 0 || pendingCount != 0 {
		t.Fatalf("leaked server state: activeConns=%d pending=%d", activeCount, pendingCount)
	}
}

func TestServerRapidShutdownWithConcurrentConnects(t *testing.T) {
	for i := 0; i < 10; i++ {
		port := reserveFreePort(t)
		addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			done <- RunServer(ctx, ServerOptions{Port: strconv.Itoa(port), Token: "race-tok"})
		}()
		waitForTCPReady(t, addr, 3*time.Second)

		var dialWG sync.WaitGroup
		for j := 0; j < 4; j++ {
			dialWG.Add(1)
			go func() {
				defer dialWG.Done()
				c, err := net.DialTimeout("tcp", addr, 500*time.Millisecond)
				if err == nil {
					_, _ = c.Write([]byte("GET /status HTTP/1.1\r\nHost: localhost\r\n\r\n"))
					_ = c.Close()
				}
			}()
		}

		cancel()
		if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
			t.Fatalf("iteration %d RunServer err: %v", i, err)
		}
		dialWG.Wait()
	}
}

func TestWSAdapterFetchStatusDoesNotLeakGoroutines(t *testing.T) {
	const token = "no-leak-token"
	rs := startTestServer(t, token)
	adapter := wsAdapter{useTLS: true}

	// Warm up once.
	if _, err := adapter.FetchStatus(context.Background(), rs.addr, token); err != nil {
		t.Fatalf("warmup FetchStatus: %v", err)
	}
	runtime.GC()
	time.Sleep(50 * time.Millisecond)
	baseGoroutines := runtime.NumGoroutine()

	const iterations = 25
	for i := 0; i < iterations; i++ {
		if _, err := adapter.FetchStatus(context.Background(), rs.addr, token); err != nil {
			t.Fatalf("FetchStatus #%d: %v", i, err)
		}
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		runtime.GC()
		if runtime.NumGoroutine() <= baseGoroutines+4 {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("goroutine count grew from %d to %d after %d FetchStatus calls", baseGoroutines, runtime.NumGoroutine(), iterations)
}

func TestServerLPEndpoints401OnBadToken(t *testing.T) {
	const goodToken = "lp-auth-token"
	rs := startTestServer(t, goodToken)

	httpClient := &http.Client{
		Timeout: 5 * time.Second,
	}

	badTokens := []string{"", "wrong-token", goodToken + "x"}

	// /lp/probe is a GET — verify it returns 401 with bad tokens.
	for _, tok := range badTokens {
		u := fmt.Sprintf("http://%s/lp/probe", rs.addr)
		if tok != "" {
			u += "?token=" + url.QueryEscape(tok)
		}
		resp, err := httpClient.Get(u)
		if err != nil {
			t.Fatalf("GET /lp/probe (token=%q): %v", tok, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("GET /lp/probe (token=%q) status = %d, want 401", tok, resp.StatusCode)
		}
	}

	// /lp/open is a POST — verify it returns 401 with bad tokens.
	for _, tok := range badTokens {
		u := fmt.Sprintf("http://%s/lp/open?role=expose&service=test&port=1234", rs.addr)
		if tok != "" {
			u += "&token=" + url.QueryEscape(tok)
		}
		resp, err := httpClient.Post(u, "", nil)
		if err != nil {
			t.Fatalf("POST /lp/open (token=%q): %v", tok, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("POST /lp/open (token=%q) status = %d, want 401", tok, resp.StatusCode)
		}
	}

	// /lp/poll is a GET — verify it returns 401 with bad tokens.
	for _, tok := range badTokens {
		u := fmt.Sprintf("http://%s/lp/poll?id=nonexistent", rs.addr)
		if tok != "" {
			u += "&token=" + url.QueryEscape(tok)
		}
		resp, err := httpClient.Get(u)
		if err != nil {
			t.Fatalf("GET /lp/poll (token=%q): %v", tok, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("GET /lp/poll (token=%q) status = %d, want 401", tok, resp.StatusCode)
		}
	}

	// /lp/push is a POST — verify it returns 401 with bad tokens.
	for _, tok := range badTokens {
		u := fmt.Sprintf("http://%s/lp/push?id=nonexistent", rs.addr)
		if tok != "" {
			u += "&token=" + url.QueryEscape(tok)
		}
		resp, err := httpClient.Post(u, "application/octet-stream", strings.NewReader("data"))
		if err != nil {
			t.Fatalf("POST /lp/push (token=%q): %v", tok, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("POST /lp/push (token=%q) status = %d, want 401", tok, resp.StatusCode)
		}
	}

	// /lp/close is a POST — verify it returns 401 with bad tokens.
	for _, tok := range badTokens {
		u := fmt.Sprintf("http://%s/lp/close?id=nonexistent", rs.addr)
		if tok != "" {
			u += "&token=" + url.QueryEscape(tok)
		}
		resp, err := httpClient.Post(u, "", nil)
		if err != nil {
			t.Fatalf("POST /lp/close (token=%q): %v", tok, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("POST /lp/close (token=%q) status = %d, want 401", tok, resp.StatusCode)
		}
	}

	// With the good token /lp/probe must return 204.
	resp, err := httpClient.Get(fmt.Sprintf("http://%s/lp/probe?token=%s", rs.addr, goodToken))
	if err != nil {
		t.Fatalf("GET /lp/probe good token: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("GET /lp/probe good token status = %d, want 204", resp.StatusCode)
	}
}

func TestServerLPPollReturns204OnTimeout(t *testing.T) {
	const token = "lp-poll-timeout-token"
	rs := startTestServer(t, token)

	// Open an LP session so we have a valid session id to poll against.
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	q := url.Values{}
	q.Set("service", "poll-test")
	q.Set("port", "9999")
	q.Set("token", token)
	q.Set("role", "expose")
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, fmt.Sprintf("http://%s/lp/open?%s", rs.addr, q.Encode()), nil)
	if err != nil {
		t.Fatalf("create /lp/open request: %v", err)
	}
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("POST /lp/open: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /lp/open status = %d, body = %s", resp.StatusCode, string(body))
	}

	var openReply struct {
		Op  string `json:"op"`
		SID string `json:"sid"`
	}
	if err := json.Unmarshal(body, &openReply); err != nil {
		t.Fatalf("decode /lp/open reply: %v", err)
	}
	if openReply.Op != "ok" || openReply.SID == "" {
		t.Fatalf("unexpected /lp/open reply: %s", string(body))
	}

	pollQ := url.Values{}
	pollQ.Set("id", openReply.SID)
	pollQ.Set("token", token)
	drainReq, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("http://%s/lp/poll?%s", rs.addr, pollQ.Encode()), nil)
	if err != nil {
		t.Fatalf("create drain /lp/poll request: %v", err)
	}
	drainResp, err := client.Do(drainReq)
	if err != nil {
		t.Fatalf("drain GET /lp/poll: %v", err)
	}
	drainBody, _ := io.ReadAll(drainResp.Body)
	_ = drainResp.Body.Close()
	if drainResp.StatusCode != http.StatusOK {
		t.Fatalf("drain poll expected 200, got %d", drainResp.StatusCode)
	}
	if !strings.Contains(string(drainBody), "welcome") {
		t.Fatalf("drain poll body = %q, expected welcome message", string(drainBody))
	}

	pollReq, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("http://%s/lp/poll?%s", rs.addr, pollQ.Encode()), nil)
	if err != nil {
		t.Fatalf("create /lp/poll request: %v", err)
	}
	pollClient := &http.Client{Timeout: 35 * time.Second}
	start := time.Now()
	pollResp, err := pollClient.Do(pollReq)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("GET /lp/poll: %v", err)
	}
	_, _ = io.Copy(io.Discard, pollResp.Body)
	_ = pollResp.Body.Close()

	if pollResp.StatusCode != http.StatusNoContent {
		t.Fatalf("GET /lp/poll status = %d, want 204 (No Content)", pollResp.StatusCode)
	}
	if elapsed < 20*time.Second {
		t.Fatalf("poll returned too early (%v), expected server to hold for ~25s", elapsed)
	}
}

func TestServerLPPollCapsBodyAtMaxPollBytes(t *testing.T) {
	const token = "lp-cap-token"
	srv := newTunnelServer(context.Background(), token)
	defer srv.closeAll()

	sess := srv.newLPSession()
	if sess == nil {
		t.Fatal("newLPSession returned nil")
	}

	ts := httptest.NewServer(srv)
	defer ts.Close()

	// Write 16 KiB unaligned head + 33 * 32 KiB chunks = 1 MiB + 16 KiB across 34 chunks (< lpStreamDepth).
	totalSize := lpMaxPollBytes + 16*1024
	want := make([]byte, totalSize)
	for i := range want {
		want[i] = byte(i*13 + 7)
	}
	if _, err := sess.outbound.Write(want[:16*1024]); err != nil {
		t.Fatalf("write head: %v", err)
	}
	if _, err := sess.outbound.Write(want[16*1024:]); err != nil {
		t.Fatalf("write tail: %v", err)
	}

	pollURL := fmt.Sprintf("%s/lp/poll?id=%s&token=%s", ts.URL, sess.id, token)
	client := &http.Client{Timeout: 5 * time.Second}
	var got []byte
	for len(got) < len(want) {
		resp, err := client.Get(pollURL)
		if err != nil {
			t.Fatalf("GET /lp/poll: %v", err)
		}
		chunk, readErr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if readErr != nil {
			t.Fatalf("read /lp/poll body: %v", readErr)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET /lp/poll status = %d, want 200", resp.StatusCode)
		}
		if len(chunk) > lpMaxPollBytes {
			t.Fatalf("poll returned %d bytes, exceeds lpMaxPollBytes (%d)", len(chunk), lpMaxPollBytes)
		}
		got = append(got, chunk...)
	}

	if !bytes.Equal(got, want) {
		t.Fatalf("reassembled payload mismatch: got %d bytes, want %d bytes", len(got), len(want))
	}
}

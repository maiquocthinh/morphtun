package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

// --- Transport Interface & Registry ---

type ServiceKind string

const (
	KindTCP ServiceKind = "tcp"
	KindUDP ServiceKind = "udp"
)

const (
	transportRequestTimeout = 10 * time.Second
	lpPollClientWait        = 30 * time.Second
	lpOpenTimeout           = BridgeWaitTimeout + 5*time.Second
)

type TransportAdapter interface {
	ID() string
	Tier() string
	Supports(kind ServiceKind) bool
	Implemented() bool
	Detect(ctx context.Context, server, token string) error
	FetchStatus(ctx context.Context, server, token string) ([]ServiceInfo, error)
	DialEndpoint(ctx context.Context, server, path string, query url.Values) (CtrlConn, error)
	DialUseStream(ctx context.Context, server, service, token string) (io.ReadWriteCloser, error)
	DialStream(ctx context.Context, server, path string, query url.Values) (io.ReadWriteCloser, error)
}

func IsTransportError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, ErrUnauthorized) ||
		errors.Is(err, ErrServiceOffline) ||
		errors.Is(err, ErrServiceExists) ||
		errors.Is(err, ErrNotImplemented) ||
		errors.Is(err, ErrConfigMissing) ||
		errors.Is(err, ErrTokenMissing) ||
		errors.Is(err, ErrNonTTYInput) ||
		errors.Is(err, context.Canceled) {
		return false
	}
	return true
}

func allAdapters() []TransportAdapter {
	return []TransportAdapter{
		rawTCPAdapter{},
		rawUDPAdapter{},
		wsAdapter{useTLS: true},
		wsAdapter{useTLS: false},
		httpLongPollAdapter{useTLS: true},
		httpLongPollAdapter{useTLS: false},
	}
}

// --- b1: Raw TCP ---

type rawTCPAdapter struct{}

func (rawTCPAdapter) ID() string                     { return "tcp" }
func (rawTCPAdapter) Tier() string                   { return "b1" }
func (rawTCPAdapter) Supports(kind ServiceKind) bool { return kind == KindTCP }
func (rawTCPAdapter) Implemented() bool              { return true }

func (rawTCPAdapter) Detect(ctx context.Context, server, token string) error {
	reply, err := rawTCPExchange(ctx, server, rawRequest{Op: rawOpProbe, Token: token})
	if err != nil {
		return err
	}
	return checkReplyOp(reply.Op, reply.Error, "probe")
}

func (rawTCPAdapter) FetchStatus(ctx context.Context, server, token string) ([]ServiceInfo, error) {
	reply, err := rawTCPExchange(ctx, server, rawRequest{Op: rawOpStatus, Token: token})
	if err != nil {
		return nil, err
	}
	if err := checkReplyOp(reply.Op, reply.Error, "status"); err != nil {
		return nil, err
	}
	if reply.Services == nil {
		return []ServiceInfo{}, nil
	}
	return reply.Services, nil
}

func (rawTCPAdapter) DialEndpoint(ctx context.Context, server, path string, query url.Values) (CtrlConn, error) {
	conn, err := dialRawConn(ctx, server)
	if err != nil {
		return nil, err
	}
	req := rawRequest{
		Op:      rawOpExpose,
		Token:   query.Get("token"),
		Service: query.Get("service"),
		Port:    query.Get("port"),
	}
	if err := writeRawRequest(conn, req); err != nil {
		_ = conn.Close()
		return nil, err
	}

	rc := newRawCtrlConn(conn)
	msg, err := rc.ReadCtrl()
	if err != nil {
		_ = rc.Close()
		return nil, err
	}
	if err := checkReplyOp(msg.Op, msg.Error, "/expose"); err != nil {
		_ = rc.Close()
		return nil, err
	}
	return rc, nil
}

func (rawTCPAdapter) DialUseStream(ctx context.Context, server, service, token string) (io.ReadWriteCloser, error) {
	return dialRawStream(ctx, server, rawRequest{Op: rawOpUse, Token: token, Service: service})
}

func (rawTCPAdapter) DialStream(ctx context.Context, server, path string, query url.Values) (io.ReadWriteCloser, error) {
	return dialRawStream(ctx, server, rawRequest{
		Op:     rawOpData,
		Token:  query.Get("token"),
		ConnID: query.Get("conn_id"),
	})
}

func dialRawConn(ctx context.Context, server string) (net.Conn, error) {
	d := &net.Dialer{Timeout: transportRequestTimeout, KeepAlive: PingInterval}
	return d.DialContext(ctx, "tcp", server)
}

func writeRawRequest(conn net.Conn, req rawRequest) error {
	raw, err := json.Marshal(req)
	if err != nil {
		return err
	}
	buf := make([]byte, 0, len(rawMagic)+len(raw)+1)
	buf = append(buf, rawMagic...)
	buf = append(buf, raw...)
	buf = append(buf, '\n')
	_ = conn.SetWriteDeadline(time.Now().Add(WriteTimeout))
	_, err = conn.Write(buf)
	_ = conn.SetWriteDeadline(time.Time{})
	return err
}

func rawTCPExchange(ctx context.Context, server string, req rawRequest) (rawReply, error) {
	conn, err := dialRawConn(ctx, server)
	if err != nil {
		return rawReply{}, err
	}
	defer conn.Close()

	if err := writeRawRequest(conn, req); err != nil {
		return rawReply{}, err
	}
	_ = conn.SetReadDeadline(time.Now().Add(transportRequestTimeout))
	line, err := bufio.NewReader(conn).ReadBytes('\n')
	if err != nil {
		return rawReply{}, err
	}
	var reply rawReply
	if err := json.Unmarshal(line, &reply); err != nil {
		return rawReply{}, fmt.Errorf("decode raw reply: %w", err)
	}
	return reply, nil
}

func dialRawStream(ctx context.Context, server string, req rawRequest) (io.ReadWriteCloser, error) {
	conn, err := dialRawConn(ctx, server)
	if err != nil {
		return nil, err
	}
	if err := writeRawRequest(conn, req); err != nil {
		_ = conn.Close()
		return nil, err
	}

	_ = conn.SetReadDeadline(time.Now().Add(transportRequestTimeout))
	br := bufio.NewReader(conn)
	line, err := br.ReadBytes('\n')
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetReadDeadline(time.Time{})

	var reply rawReply
	if err := json.Unmarshal(line, &reply); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("decode raw reply: %w", err)
	}
	if err := checkReplyOp(reply.Op, reply.Error, req.Op); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return &rawPipeConn{conn: conn, br: br}, nil
}

type rawPipeConn struct {
	conn net.Conn
	br   *bufio.Reader
}

var _ io.ReadWriteCloser = (*rawPipeConn)(nil)

func (p *rawPipeConn) Read(b []byte) (int, error)  { return p.br.Read(b) }
func (p *rawPipeConn) Write(b []byte) (int, error) { return p.conn.Write(b) }
func (p *rawPipeConn) Close() error                { return p.conn.Close() }

func checkReplyOp(op, errText, label string) error {
	switch op {
	case OpOK:
		return nil
	case OpError:
		return mapServerError(errText)
	default:
		return fmt.Errorf("unexpected response op %q from %s", op, label)
	}
}

func mapServerError(text string) error {
	lower := strings.ToLower(strings.TrimSpace(text))
	switch {
	case strings.Contains(lower, "unauthorized"):
		return fmt.Errorf("%w: %s", ErrUnauthorized, text)
	case strings.Contains(lower, "offline"):
		return fmt.Errorf("%w: %s", ErrServiceOffline, text)
	case strings.Contains(lower, "already exists"):
		return fmt.Errorf("%w: %s", ErrServiceExists, text)
	case text != "":
		return errors.New(text)
	default:
		return errors.New("server rejected request")
	}
}

// --- b1: Raw UDP (stub) ---

type rawUDPAdapter struct{}

func (rawUDPAdapter) ID() string                     { return "udp" }
func (rawUDPAdapter) Tier() string                   { return "b1" }
func (rawUDPAdapter) Supports(kind ServiceKind) bool { return kind == KindUDP }
func (rawUDPAdapter) Implemented() bool              { return false }
func (rawUDPAdapter) Detect(context.Context, string, string) error {
	return ErrNotImplemented
}
func (rawUDPAdapter) FetchStatus(context.Context, string, string) ([]ServiceInfo, error) {
	return nil, ErrNotImplemented
}
func (rawUDPAdapter) DialEndpoint(context.Context, string, string, url.Values) (CtrlConn, error) {
	return nil, ErrNotImplemented
}
func (rawUDPAdapter) DialUseStream(context.Context, string, string, string) (io.ReadWriteCloser, error) {
	return nil, ErrNotImplemented
}
func (rawUDPAdapter) DialStream(context.Context, string, string, url.Values) (io.ReadWriteCloser, error) {
	return nil, ErrNotImplemented
}

// --- b2: WebSocket ws(s) ---

type wsAdapter struct {
	useTLS bool
}

func (a wsAdapter) ID() string {
	if a.useTLS {
		return "ws(s):tls"
	}
	return "ws(s):plain"
}

func (a wsAdapter) Tier() string { return "b2" }

func (a wsAdapter) Supports(kind ServiceKind) bool {
	return kind == KindTCP || kind == KindUDP
}

func (a wsAdapter) Implemented() bool { return true }

func buildHTTPURL(useTLS bool, server, path string, query url.Values) string {
	scheme := "http"
	if useTLS {
		scheme = "https"
	}
	u := &url.URL{
		Scheme:   scheme,
		Host:     server,
		Path:     path,
		RawQuery: query.Encode(),
	}
	return u.String()
}

func (a wsAdapter) wsURL(server, path string, query url.Values) string {
	scheme := "ws"
	if a.useTLS {
		scheme = "wss"
	}
	u := &url.URL{
		Scheme:   scheme,
		Host:     server,
		Path:     path,
		RawQuery: query.Encode(),
	}
	return u.String()
}

func (a wsAdapter) newHTTPClient() *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.DisableKeepAlives = true
	if a.useTLS {
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}
	return &http.Client{
		Timeout:   transportRequestTimeout,
		Transport: tr,
	}
}

func (a wsAdapter) newDialer() *websocket.Dialer {
	d := &websocket.Dialer{
		Proxy:            http.ProxyFromEnvironment,
		HandshakeTimeout: transportRequestTimeout,
	}
	if a.useTLS {
		d.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}
	return d
}

func fetchHTTPStatus(ctx context.Context, client *http.Client, useTLS bool, server, token string) ([]ServiceInfo, error) {
	defer client.CloseIdleConnections()
	q := url.Values{}
	q.Set("token", token)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, buildHTTPURL(useTLS, server, "/status", q), nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusUnauthorized {
		return nil, ErrUnauthorized
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return nil, fmt.Errorf("status check failed: HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var statusResp StatusResponse
	if err := json.NewDecoder(resp.Body).Decode(&statusResp); err != nil {
		return nil, fmt.Errorf("decode /status response: %w", err)
	}
	return statusResp.Services, nil
}

func (a wsAdapter) FetchStatus(ctx context.Context, server, token string) ([]ServiceInfo, error) {
	return fetchHTTPStatus(ctx, a.newHTTPClient(), a.useTLS, server, token)
}

func (a wsAdapter) dialWS(ctx context.Context, server, path string, query url.Values) (*SafeWS, error) {
	conn, resp, err := a.newDialer().DialContext(ctx, a.wsURL(server, path, query), nil)
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	if err != nil {
		if resp != nil && resp.StatusCode == http.StatusUnauthorized {
			return nil, fmt.Errorf("%w: %v", ErrUnauthorized, err)
		}
		if errors.Is(err, websocket.ErrBadHandshake) && resp != nil && resp.StatusCode == http.StatusUnauthorized {
			return nil, fmt.Errorf("%w: %v", ErrUnauthorized, err)
		}
		return nil, err
	}
	return NewSafeWS(conn), nil
}

func (a wsAdapter) Detect(ctx context.Context, server, token string) error {
	if _, err := a.FetchStatus(ctx, server, token); err != nil {
		return err
	}
	q := url.Values{}
	q.Set("conn_id", "__morphtun_probe__")
	q.Set("token", token)
	sws, err := a.dialWS(ctx, server, "/data", q)
	if err != nil {
		return err
	}
	_ = sws.Close()
	return nil
}

func (a wsAdapter) DialEndpoint(ctx context.Context, server, path string, query url.Values) (CtrlConn, error) {
	return a.dialWS(ctx, server, path, query)
}

func (a wsAdapter) DialStream(ctx context.Context, server, path string, query url.Values) (io.ReadWriteCloser, error) {
	return a.dialWS(ctx, server, path, query)
}

func (a wsAdapter) DialUseStream(ctx context.Context, server, service, token string) (io.ReadWriteCloser, error) {
	q := url.Values{}
	q.Set("service", service)
	q.Set("token", token)
	sws, err := a.dialWS(ctx, server, "/use", q)
	if err != nil {
		return nil, err
	}
	msg, err := sws.ReadCtrl()
	if err != nil {
		_ = sws.Close()
		return nil, err
	}
	switch msg.Op {
	case OpOK:
		return sws, nil
	case OpError:
		_ = sws.Close()
		if msg.Error != "" {
			return nil, fmt.Errorf("%w: %s", ErrServiceOffline, msg.Error)
		}
		return nil, ErrServiceOffline
	default:
		_ = sws.Close()
		return nil, fmt.Errorf("unexpected response op %q from /use", msg.Op)
	}
}

// --- b3: HTTP(S) Long-Poll ---

type httpLongPollAdapter struct {
	useTLS bool
}

func (a httpLongPollAdapter) ID() string {
	if a.useTLS {
		return "http(s):tls"
	}
	return "http(s):plain"
}

func (httpLongPollAdapter) Tier() string { return "b3" }

func (httpLongPollAdapter) Supports(kind ServiceKind) bool {
	return kind == KindTCP || kind == KindUDP
}

func (httpLongPollAdapter) Implemented() bool { return true }

func (a httpLongPollAdapter) newHTTPClient() *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if a.useTLS {
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}
	return &http.Client{Transport: tr}
}

func (a httpLongPollAdapter) FetchStatus(ctx context.Context, server, token string) ([]ServiceInfo, error) {
	ctx, cancel := context.WithTimeout(ctx, transportRequestTimeout)
	defer cancel()
	return fetchHTTPStatus(ctx, a.newHTTPClient(), a.useTLS, server, token)
}

func (a httpLongPollAdapter) Detect(ctx context.Context, server, token string) error {
	if _, err := a.FetchStatus(ctx, server, token); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, transportRequestTimeout)
	defer cancel()

	q := url.Values{}
	q.Set("token", token)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, buildHTTPURL(a.useTLS, server, "/lp/probe", q), nil)
	if err != nil {
		return err
	}
	client := a.newHTTPClient()
	defer client.CloseIdleConnections()
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusNoContent:
		return nil
	case http.StatusUnauthorized:
		return ErrUnauthorized
	default:
		return fmt.Errorf("long-poll probe failed: HTTP %d", resp.StatusCode)
	}
}

func (a httpLongPollAdapter) openSession(ctx context.Context, server, role string, query url.Values) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, lpOpenTimeout)
	defer cancel()

	q := url.Values{}
	for k, vs := range query {
		q[k] = vs
	}
	q.Set("role", role)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, buildHTTPURL(a.useTLS, server, "/lp/open", q), nil)
	if err != nil {
		return "", err
	}
	client := a.newHTTPClient()
	defer client.CloseIdleConnections()
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, 4096))
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if readErr != nil {
		return "", readErr
	}
	if resp.StatusCode == http.StatusUnauthorized {
		return "", ErrUnauthorized
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("/lp/open failed: HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var reply lpOpenReply
	if err := json.Unmarshal(body, &reply); err != nil {
		return "", fmt.Errorf("decode /lp/open reply: %w", err)
	}
	if err := checkReplyOp(reply.Op, reply.Error, "/lp/open"); err != nil {
		return "", err
	}
	if reply.SID == "" {
		return "", errors.New("server accepted /lp/open without a session id")
	}
	return reply.SID, nil
}

func (a httpLongPollAdapter) DialEndpoint(ctx context.Context, server, path string, query url.Values) (CtrlConn, error) {
	sess, err := a.openSession(ctx, server, "expose", query)
	if err != nil {
		return nil, err
	}
	return newLPClientConn(ctx, a, server, query.Get("token"), sess), nil
}

func (a httpLongPollAdapter) DialUseStream(ctx context.Context, server, service, token string) (io.ReadWriteCloser, error) {
	q := url.Values{}
	q.Set("service", service)
	q.Set("token", token)
	sess, err := a.openSession(ctx, server, "use", q)
	if err != nil {
		return nil, err
	}
	return newLPClientConn(ctx, a, server, token, sess), nil
}

func (a httpLongPollAdapter) DialStream(ctx context.Context, server, path string, query url.Values) (io.ReadWriteCloser, error) {
	sess, err := a.openSession(ctx, server, "data", query)
	if err != nil {
		return nil, err
	}
	return newLPClientConn(ctx, a, server, query.Get("token"), sess), nil
}

type lpClientConn struct {
	adapter httpLongPollAdapter
	server  string
	token   string
	sid     string

	client *http.Client
	pipe   *lpStream
	lr     lpLineReader

	ctx    context.Context
	cancel context.CancelFunc

	done      chan struct{}
	closeOnce sync.Once
	readMu    sync.Mutex
}

var (
	_ CtrlConn           = (*lpClientConn)(nil)
	_ io.ReadWriteCloser = (*lpClientConn)(nil)
)

func newLPClientConn(ctx context.Context, adapter httpLongPollAdapter, server, token, sid string) *lpClientConn {
	ctx, cancel := context.WithCancel(ctx)
	c := &lpClientConn{
		adapter: adapter,
		server:  server,
		token:   token,
		sid:     sid,
		client:  adapter.newHTTPClient(),
		pipe:    newLPStream(),
		ctx:     ctx,
		cancel:  cancel,
		done:    make(chan struct{}),
	}
	c.lr = lpLineReader{r: c.pipe, respond: c.WriteCtrl}
	go c.pollLoop()
	return c
}

func (c *lpClientConn) pollLoop() {
	for {
		q := url.Values{}
		q.Set("id", c.sid)
		q.Set("token", c.token)
		reqCtx, cancel := context.WithTimeout(c.ctx, lpPollClientWait)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, buildHTTPURL(c.adapter.useTLS, c.server, "/lp/poll", q), nil)
		if err != nil {
			cancel()
			c.abort()
			return
		}
		resp, err := c.client.Do(req)
		if err != nil {
			cancel()
			c.abort()
			return
		}
		// read the body before cancel: cancelling mid-read truncates the poll
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, lpMaxPollBytes+1))
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		cancel()
		if readErr != nil {
			c.abort()
			return
		}
		switch resp.StatusCode {
		case http.StatusOK:
			if len(body) > lpMaxPollBytes {
				c.abort()
				return
			}
			if _, err := c.pipe.Write(body); err != nil {
				c.abort()
				return
			}
		case http.StatusNoContent:
			// server already held the request, so re-polling cannot spin hot
		default:
			c.abort()
			return
		}
	}
}

func (c *lpClientConn) abort() { c.shutdown(false) }

func (c *lpClientConn) shutdown(sendClose bool) {
	c.closeOnce.Do(func() {
		close(c.done)
		c.cancel()
		_ = c.pipe.Close()
		if sendClose {
			ctx, cancel := context.WithTimeout(context.Background(), transportRequestTimeout)
			q := url.Values{}
			q.Set("id", c.sid)
			q.Set("token", c.token)
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, buildHTTPURL(c.adapter.useTLS, c.server, "/lp/close", q), nil)
			if err == nil {
				if resp, err := c.client.Do(req); err == nil {
					_, _ = io.Copy(io.Discard, resp.Body)
					_ = resp.Body.Close()
				}
			}
			cancel()
			c.client.CloseIdleConnections()
		}
	})
}

func (c *lpClientConn) Read(p []byte) (int, error) { return c.pipe.Read(p) }

func (c *lpClientConn) Write(b []byte) (int, error) {
	if len(b) == 0 {
		select {
		case <-c.done:
			return 0, io.ErrClosedPipe
		default:
			return 0, nil
		}
	}
	q := url.Values{}
	q.Set("id", c.sid)
	q.Set("token", c.token)
	reqCtx, cancel := context.WithCancel(c.ctx)
	defer cancel()
	// private copy: the transport may still drain the body reader after Do returns
	body := make([]byte, len(b))
	copy(body, b)
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, buildHTTPURL(c.adapter.useTLS, c.server, "/lp/push", q), bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return 0, err
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
		return len(b), nil
	case http.StatusNotFound, http.StatusGone:
		return 0, io.ErrClosedPipe
	default:
		return 0, fmt.Errorf("lp push: HTTP %d", resp.StatusCode)
	}
}

func (c *lpClientConn) WriteCtrl(msg CtrlMsg) error {
	raw, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	_, err = c.Write(append(raw, '\n'))
	return err
}

func (c *lpClientConn) ReadCtrl() (CtrlMsg, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	return c.lr.next()
}

func (c *lpClientConn) Close() error {
	c.shutdown(true)
	return nil
}

func (c *lpClientConn) Done() <-chan struct{} { return c.done }

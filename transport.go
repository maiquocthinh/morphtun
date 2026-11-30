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
}

type StreamTransport interface {
	TransportAdapter
	DialUseStream(ctx context.Context, server, service, token string) (io.ReadWriteCloser, error)
	DialStream(ctx context.Context, server, path string, query url.Values) (io.ReadWriteCloser, error)
}

type PacketTransport interface {
	TransportAdapter
	DialUsePackets(ctx context.Context, server, service, token string) (PacketStream, error)
	DialPackets(ctx context.Context, server, path string, query url.Values) (PacketStream, error)
}

var (
	_ StreamTransport = rawTCPAdapter{}
	_ PacketTransport = rawUDPAdapter{}
	_ StreamTransport = wsAdapter{}
	_ PacketTransport = wsAdapter{}
	_ StreamTransport = httpLongPollAdapter{}
	_ PacketTransport = httpLongPollAdapter{}
)

func dialUseStream(ctx context.Context, a TransportAdapter, server, service, token string) (io.ReadWriteCloser, error) {
	st, ok := a.(StreamTransport)
	if !ok {
		return nil, ErrNotImplemented
	}
	return st.DialUseStream(ctx, server, service, token)
}

func dialDataStream(ctx context.Context, a TransportAdapter, server, path string, query url.Values) (io.ReadWriteCloser, error) {
	st, ok := a.(StreamTransport)
	if !ok {
		return nil, ErrNotImplemented
	}
	return st.DialStream(ctx, server, path, query)
}

func dialUsePackets(ctx context.Context, a TransportAdapter, server, service, token string) (PacketStream, error) {
	pt, ok := a.(PacketTransport)
	if !ok {
		return nil, ErrNotImplemented
	}
	return pt.DialUsePackets(ctx, server, service, token)
}

func dialDataPackets(ctx context.Context, a TransportAdapter, server, path string, query url.Values) (PacketStream, error) {
	pt, ok := a.(PacketTransport)
	if !ok {
		return nil, ErrNotImplemented
	}
	return pt.DialPackets(ctx, server, path, query)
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
		Kind:    ServiceKind(query.Get("kind")),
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

// --- b1: Raw UDP ---

const (
	udpProbeAttempts           = 3
	udpProbeAttemptTimeout     = 800 * time.Millisecond
	udpOpenRetryAttempts       = 3
	udpOpenRetryTimeout        = 500 * time.Millisecond
	udpClientKeepaliveInterval = 25 * time.Second
)

type rawUDPAdapter struct{}

func (rawUDPAdapter) ID() string                     { return "udp" }
func (rawUDPAdapter) Tier() string                   { return "b1" }
func (rawUDPAdapter) Supports(kind ServiceKind) bool { return kind == KindUDP }
func (rawUDPAdapter) Implemented() bool              { return true }

func (rawUDPAdapter) dialControlAdapter(ctx context.Context, server, token string) (TransportAdapter, error) {
	return probeCandidates(ctx, server, token, KindTCP, adaptersForKind(KindTCP))
}

func (rawUDPAdapter) Detect(ctx context.Context, server, token string) error {
	nonce, err := generateHexToken(8)
	if err != nil {
		return err
	}
	_, _, _, err = exchangeUDPReply(ctx, server, udpPktProbe, udpOpenReq{
		Token: token,
		ReqID: nonce,
	}, udpProbeAttempts, udpProbeAttemptTimeout, "udp probe", false)
	return err
}

func (a rawUDPAdapter) FetchStatus(ctx context.Context, server, token string) ([]ServiceInfo, error) {
	ctrlAdapter, err := a.dialControlAdapter(ctx, server, token)
	if err != nil {
		return nil, err
	}
	return ctrlAdapter.FetchStatus(ctx, server, token)
}

func (a rawUDPAdapter) DialEndpoint(ctx context.Context, server, path string, query url.Values) (CtrlConn, error) {
	ctrlAdapter, err := a.dialControlAdapter(ctx, server, query.Get("token"))
	if err != nil {
		return nil, err
	}
	return ctrlAdapter.DialEndpoint(ctx, server, path, query)
}

func (rawUDPAdapter) DialUsePackets(ctx context.Context, server, service, token string) (PacketStream, error) {
	return dialUDPPacketSession(ctx, server, udpPktOpenUse, udpOpenReq{
		Token:   token,
		Service: service,
	}, "udp open use")
}

func (rawUDPAdapter) DialPackets(ctx context.Context, server, path string, query url.Values) (PacketStream, error) {
	return dialUDPPacketSession(ctx, server, udpPktOpenData, udpOpenReq{
		Token:  query.Get("token"),
		ConnID: query.Get("conn_id"),
	}, "udp open data")
}

func exchangeUDPReply(
	ctx context.Context,
	server string,
	pktType byte,
	req udpOpenReq,
	attempts int,
	attemptTimeout time.Duration,
	label string,
	keepOpen bool,
) (net.Conn, udpOpenReply, [][]byte, error) {
	pkt, err := encodeUDPControlPacket(pktType, req)
	if err != nil {
		return nil, udpOpenReply{}, nil, err
	}

	d := &net.Dialer{Timeout: attemptTimeout}
	conn, err := d.DialContext(ctx, "udp", server)
	if err != nil {
		return nil, udpOpenReply{}, nil, err
	}

	stopWatch := make(chan struct{})
	var watchWG sync.WaitGroup
	watchWG.Add(1)
	go func() {
		defer watchWG.Done()
		select {
		case <-ctx.Done():
			_ = conn.SetDeadline(time.Now())
		case <-stopWatch:
		}
	}()
	stopWatcher := func() {
		close(stopWatch)
		watchWG.Wait()
	}
	cleanup := func() {
		stopWatcher()
		_ = conn.Close()
	}

	buf := make([]byte, udpDataHeaderSize+maxUDPPacketBytes)
	var (
		lastErr   error
		earlyData [][]byte
	)
	for attempt := 0; attempt < attempts; attempt++ {
		if ctx.Err() != nil {
			cleanup()
			return nil, udpOpenReply{}, nil, ctx.Err()
		}
		attemptDeadline := time.Now().Add(attemptTimeout)
		if err := conn.SetWriteDeadline(attemptDeadline); err != nil {
			cleanup()
			return nil, udpOpenReply{}, nil, err
		}
		if _, err := conn.Write(pkt); err != nil {
			if ctx.Err() != nil {
				cleanup()
				return nil, udpOpenReply{}, nil, ctx.Err()
			}
			lastErr = err
			continue
		}
		if err := conn.SetReadDeadline(attemptDeadline); err != nil {
			cleanup()
			return nil, udpOpenReply{}, nil, err
		}
		for {
			n, rerr := conn.Read(buf)
			if rerr != nil {
				if ctx.Err() != nil {
					cleanup()
					return nil, udpOpenReply{}, nil, ctx.Err()
				}
				lastErr = rerr
				break
			}
			replyType, body, ok := decodeUDPPacket(buf[:n])
			if !ok {
				continue
			}
			if replyType == udpPktData {
				if keepOpen && len(earlyData) < 64 {
					raw := make([]byte, len(body))
					copy(raw, body)
					earlyData = append(earlyData, raw)
				}
				continue
			}
			if replyType != pktType && replyType != udpPktError {
				continue
			}
			reply, decErr := decodeUDPControlReply(body)
			if decErr != nil {
				continue
			}
			if reply.ReqID != "" && reply.ReqID != req.ReqID {
				continue
			}
			if err := checkReplyOp(reply.Op, reply.Error, label); err != nil {
				cleanup()
				return nil, udpOpenReply{}, nil, err
			}
			if !keepOpen {
				cleanup()
				return nil, reply, nil, nil
			}
			stopWatcher()
			return conn, reply, earlyData, nil
		}
	}

	cleanup()
	if lastErr == nil {
		lastErr = fmt.Errorf("%s timed out", label)
	}
	return nil, udpOpenReply{}, nil, lastErr
}

func dialUDPPacketSession(ctx context.Context, server string, pktType byte, req udpOpenReq, label string) (PacketStream, error) {
	reqID, err := generateHexToken(12)
	if err != nil {
		return nil, err
	}
	req.ReqID = reqID
	conn, reply, earlyData, err := exchangeUDPReply(ctx, server, pktType, req, udpOpenRetryAttempts, udpOpenRetryTimeout, label, true)
	if err != nil {
		return nil, err
	}
	sid, sidErr := parseUDPSessionID(reply.SessionID)
	if sidErr != nil {
		_ = conn.Close()
		return nil, sidErr
	}
	var early [][]byte
	for _, raw := range earlyData {
		pktSID, payload, ok := decodeUDPSessionPacket(raw)
		if ok && pktSID == sid {
			early = append(early, payload)
		}
	}
	_ = conn.SetDeadline(time.Time{})
	return newUDPClientPacketStream(conn, sid, early), nil
}

type udpClientPacketStream struct {
	conn      net.Conn
	sid       [udpSessionIDSize]byte
	early     [][]byte
	done      chan struct{}
	closeOnce sync.Once
	readMu    sync.Mutex
	writeMu   sync.Mutex
	wg        sync.WaitGroup
}

var _ PacketStream = (*udpClientPacketStream)(nil)

func newUDPClientPacketStream(conn net.Conn, sid [udpSessionIDSize]byte, early [][]byte) *udpClientPacketStream {
	s := &udpClientPacketStream{
		conn:  conn,
		sid:   sid,
		early: early,
		done:  make(chan struct{}),
	}
	s.wg.Add(1)
	go s.keepaliveLoop()
	return s
}

func (s *udpClientPacketStream) keepaliveLoop() {
	defer s.wg.Done()
	ticker := time.NewTicker(udpClientKeepaliveInterval)
	defer ticker.Stop()

	for {
		select {
		case <-s.done:
			return
		case <-ticker.C:
			pkt, err := encodeUDPSessionPacket(udpPktKeepalive, s.sid, nil)
			if err != nil {
				_ = s.shutdown(false)
				return
			}
			if err := s.writeRaw(pkt); err != nil {
				_ = s.shutdown(false)
				return
			}
		}
	}
}

func (s *udpClientPacketStream) writeRaw(pkt []byte) error {
	select {
	case <-s.done:
		return net.ErrClosed
	default:
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	_ = s.conn.SetWriteDeadline(time.Now().Add(WriteTimeout))
	_, err := s.conn.Write(pkt)
	return err
}

func (s *udpClientPacketStream) WritePacket(pkt []byte) error {
	frame, err := encodeUDPSessionPacket(udpPktData, s.sid, pkt)
	if err != nil {
		return err
	}
	return s.writeRaw(frame)
}

func (s *udpClientPacketStream) ReadPacket() ([]byte, error) {
	s.readMu.Lock()
	defer s.readMu.Unlock()

	if len(s.early) > 0 {
		pkt := s.early[0]
		s.early[0] = nil
		s.early = s.early[1:]
		return pkt, nil
	}

	buf := make([]byte, udpDataHeaderSize+maxUDPPacketBytes)
	for {
		select {
		case <-s.done:
			return nil, net.ErrClosed
		default:
		}
		_ = s.conn.SetReadDeadline(time.Now().Add(udpSessionIdleTimeout))
		n, err := s.conn.Read(buf)
		if err != nil {
			_ = s.shutdown(false)
			return nil, err
		}
		pktType, body, ok := decodeUDPPacket(buf[:n])
		if !ok {
			continue
		}
		switch pktType {
		case udpPktData:
			sid, payload, ok := decodeUDPSessionPacket(body)
			if !ok || sid != s.sid {
				continue
			}
			out := make([]byte, len(payload))
			copy(out, payload)
			return out, nil
		case udpPktKeepalive:
			sid, _, ok := decodeUDPSessionPacket(body)
			if !ok || sid != s.sid {
				continue
			}
		case udpPktClose:
			sid, _, ok := decodeUDPSessionPacket(body)
			if !ok || sid != s.sid {
				continue
			}
			_ = s.shutdown(false)
			return nil, io.EOF
		case udpPktError:
			reply, decErr := decodeUDPControlReply(body)
			_ = s.shutdown(false)
			if decErr == nil && reply.Error != "" {
				return nil, mapServerError(reply.Error)
			}
			return nil, io.EOF
		}
	}
}

func (s *udpClientPacketStream) shutdown(sendClose bool) error {
	var err error
	s.closeOnce.Do(func() {
		close(s.done)
		if sendClose {
			if pkt, encErr := encodeUDPSessionPacket(udpPktClose, s.sid, nil); encErr == nil {
				s.writeMu.Lock()
				_ = s.conn.SetWriteDeadline(time.Now().Add(time.Second))
				_, _ = s.conn.Write(pkt)
				s.writeMu.Unlock()
			}
		}
		err = s.conn.Close()
	})
	return err
}

func (s *udpClientPacketStream) Close() error {
	err := s.shutdown(true)
	s.wg.Wait()
	return err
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

func (a wsAdapter) dialUseWS(ctx context.Context, server, service, token string, kind ServiceKind) (*SafeWS, error) {
	q := url.Values{}
	q.Set("service", service)
	q.Set("token", token)
	if kind != "" {
		q.Set("kind", string(kind))
	}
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

func (a wsAdapter) DialUseStream(ctx context.Context, server, service, token string) (io.ReadWriteCloser, error) {
	return a.dialUseWS(ctx, server, service, token, "")
}

func (a wsAdapter) DialUsePackets(ctx context.Context, server, service, token string) (PacketStream, error) {
	return a.dialUseWS(ctx, server, service, token, KindUDP)
}

func (a wsAdapter) DialPackets(ctx context.Context, server, path string, query url.Values) (PacketStream, error) {
	return a.dialWS(ctx, server, path, query)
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

func (a httpLongPollAdapter) DialUsePackets(ctx context.Context, server, service, token string) (PacketStream, error) {
	q := url.Values{}
	q.Set("service", service)
	q.Set("token", token)
	q.Set("kind", string(KindUDP))
	sess, err := a.openSession(ctx, server, "use", q)
	if err != nil {
		return nil, err
	}
	return newFramedPacketStream(newLPClientConn(ctx, a, server, token, sess)), nil
}

func (a httpLongPollAdapter) DialPackets(ctx context.Context, server, path string, query url.Values) (PacketStream, error) {
	sess, err := a.openSession(ctx, server, "data", query)
	if err != nil {
		return nil, err
	}
	return newFramedPacketStream(newLPClientConn(ctx, a, server, query.Get("token"), sess)), nil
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

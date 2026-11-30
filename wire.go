package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

// --- Protocol Types & Errors ---

const (
	OpWelcome = "welcome"
	OpOK      = "ok"
	OpOpen    = "open"
	OpError   = "error"
	OpPing    = "ping"
	OpPong    = "pong"

	PingInterval          = 30 * time.Second
	PongTimeout           = 90 * time.Second
	WriteTimeout          = 10 * time.Second
	BridgeWaitTimeout     = 10 * time.Second
	maxUDPPacketBytes     = 65535
	udpSessionIdleTimeout = 60 * time.Second
)

var (
	ErrNotImplemented = errors.New("transport not implemented")
	ErrUnauthorized   = errors.New("unauthorized")
	ErrServiceOffline = errors.New("service offline")
	ErrServiceExists  = errors.New("service already exists")
)

func normalizeKind(k ServiceKind) ServiceKind {
	if k == "" {
		return KindTCP
	}
	return k
}

type CtrlMsg struct {
	Op      string `json:"op"`
	ConnID  string `json:"conn_id,omitempty"`
	Service string `json:"service,omitempty"`
	Error   string `json:"error,omitempty"`
}

type ServiceInfo struct {
	Name        string      `json:"name"`
	Kind        ServiceKind `json:"kind,omitempty"`
	SourcePort  int         `json:"source_port"`
	ConnectedAt time.Time   `json:"connected_at"`
}

type StatusResponse struct {
	Services []ServiceInfo `json:"services"`
}

type CtrlConn interface {
	WriteCtrl(CtrlMsg) error
	ReadCtrl() (CtrlMsg, error)
	Close() error
	Done() <-chan struct{}
}

type PacketStream interface {
	ReadPacket() ([]byte, error)
	WritePacket([]byte) error
	Close() error
}

// --- Safe WebSocket Stream ---

type writeReq struct {
	msgType int
	data    []byte
	errCh   chan error
}

func sendQueued(reqs chan writeReq, done <-chan struct{}, req writeReq) error {
	select {
	case reqs <- req:
	case <-done:
		return net.ErrClosed
	}
	select {
	case err := <-req.errCh:
		return err
	case <-done:
		select {
		case err := <-req.errCh:
			return err
		default:
			return net.ErrClosed
		}
	}
}

type SafeWS struct {
	conn      *websocket.Conn
	writeCh   chan writeReq
	done      chan struct{}
	closeOnce sync.Once

	readMu sync.Mutex
	reader io.Reader
}

var (
	_ CtrlConn           = (*SafeWS)(nil)
	_ io.ReadWriteCloser = (*SafeWS)(nil)
	_ PacketStream       = (*SafeWS)(nil)
)

func NewSafeWS(conn *websocket.Conn) *SafeWS {
	_ = conn.SetReadDeadline(time.Now().Add(PongTimeout))
	conn.SetPongHandler(func(string) error {
		return conn.SetReadDeadline(time.Now().Add(PongTimeout))
	})
	s := &SafeWS{
		conn:    conn,
		writeCh: make(chan writeReq, 1),
		done:    make(chan struct{}),
	}
	go s.writeLoop()
	return s
}

func (s *SafeWS) writeLoop() {
	ticker := time.NewTicker(PingInterval)
	defer ticker.Stop()

	for {
		select {
		case <-s.done:
			return
		case req := <-s.writeCh:
			_ = s.conn.SetWriteDeadline(time.Now().Add(WriteTimeout))
			err := s.conn.WriteMessage(req.msgType, req.data)
			req.errCh <- err
			if err != nil {
				_ = s.Close()
				return
			}
		case <-ticker.C:
			err := s.conn.WriteControl(websocket.PingMessage, nil, time.Now().Add(WriteTimeout))
			if err != nil {
				_ = s.Close()
				return
			}
		}
	}
}

func (s *SafeWS) sendFrame(msgType int, payload []byte) error {
	data := make([]byte, len(payload))
	copy(data, payload)
	return sendQueued(s.writeCh, s.done, writeReq{
		msgType: msgType,
		data:    data,
		errCh:   make(chan error, 1),
	})
}

func (s *SafeWS) WriteCtrl(msg CtrlMsg) error {
	raw, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	return s.sendFrame(websocket.TextMessage, raw)
}

func (s *SafeWS) ReadCtrl() (CtrlMsg, error) {
	s.readMu.Lock()
	defer s.readMu.Unlock()

	msgType, data, err := s.conn.ReadMessage()
	if err != nil {
		return CtrlMsg{}, err
	}
	if msgType != websocket.TextMessage {
		return CtrlMsg{}, fmt.Errorf("unexpected websocket message type %d in control mode", msgType)
	}
	var msg CtrlMsg
	if err := json.Unmarshal(data, &msg); err != nil {
		return CtrlMsg{}, fmt.Errorf("decode control message: %w", err)
	}
	return msg, nil
}

func (s *SafeWS) Write(p []byte) (int, error) {
	if len(p) == 0 {
		select {
		case <-s.done:
			return 0, net.ErrClosed
		default:
			return 0, nil
		}
	}
	if err := s.sendFrame(websocket.BinaryMessage, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func decodeWSTextStreamError(r io.Reader) error {
	limited := io.LimitReader(r, 4096)
	raw, readErr := io.ReadAll(limited)
	if readErr != nil {
		return readErr
	}
	var msg CtrlMsg
	if jsonErr := json.Unmarshal(raw, &msg); jsonErr == nil && msg.Op == OpError {
		if msg.Error != "" {
			return fmt.Errorf("remote error: %s", msg.Error)
		}
		return errors.New("remote error")
	}
	return fmt.Errorf("unexpected text frame in binary stream: %s", strings.TrimSpace(string(raw)))
}

func (s *SafeWS) Read(p []byte) (int, error) {
	s.readMu.Lock()
	defer s.readMu.Unlock()

	for {
		if s.reader == nil {
			msgType, r, err := s.conn.NextReader()
			if err != nil {
				return 0, err
			}
			if msgType == websocket.TextMessage {
				return 0, decodeWSTextStreamError(r)
			}
			if msgType != websocket.BinaryMessage {
				return 0, fmt.Errorf("unexpected websocket message type %d in binary stream", msgType)
			}
			s.reader = r
		}

		n, err := s.reader.Read(p)
		if errors.Is(err, io.EOF) {
			s.reader = nil
			if n > 0 {
				return n, nil
			}
			continue
		}
		return n, err
	}
}

func (s *SafeWS) WritePacket(pkt []byte) error {
	if len(pkt) > maxUDPPacketBytes {
		return fmt.Errorf("packet size %d exceeds max %d", len(pkt), maxUDPPacketBytes)
	}
	return s.sendFrame(websocket.BinaryMessage, pkt)
}

func (s *SafeWS) ReadPacket() ([]byte, error) {
	s.readMu.Lock()
	defer s.readMu.Unlock()

	if s.reader != nil {
		return nil, errors.New("cannot read packet while stream reader is active")
	}

	msgType, r, err := s.conn.NextReader()
	if err != nil {
		return nil, err
	}
	if msgType == websocket.TextMessage {
		return nil, decodeWSTextStreamError(r)
	}
	if msgType != websocket.BinaryMessage {
		return nil, fmt.Errorf("unexpected websocket message type %d in binary stream", msgType)
	}
	data, err := io.ReadAll(io.LimitReader(r, maxUDPPacketBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxUDPPacketBytes {
		return nil, fmt.Errorf("packet size %d exceeds max %d", len(data), maxUDPPacketBytes)
	}
	return data, nil
}

func (s *SafeWS) Close() error {
	var err error
	s.closeOnce.Do(func() {
		close(s.done)
		err = s.conn.Close()
	})
	return err
}

func (s *SafeWS) Done() <-chan struct{} {
	return s.done
}

// --- Bidirectional Bridge ---

func Bridge(ctx context.Context, a, b io.ReadWriteCloser) {
	var closeOnce sync.Once
	closeBoth := func() {
		closeOnce.Do(func() {
			_ = a.Close()
			_ = b.Close()
		})
	}

	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			closeBoth()
		case <-done:
		}
	}()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(a, b)
		closeBoth()
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(b, a)
		closeBoth()
	}()

	wg.Wait()
	close(done)
	closeBoth()
}

// --- Packet Bridge & Framed Stream ---

func BridgePackets(ctx context.Context, a, b PacketStream, idle time.Duration) {
	var closeOnce sync.Once
	closeBoth := func() {
		closeOnce.Do(func() {
			_ = a.Close()
			_ = b.Close()
		})
	}

	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			closeBoth()
		case <-done:
		}
	}()

	var activity chan struct{}
	if idle > 0 {
		activity = make(chan struct{}, 1)
		go func() {
			timer := time.NewTimer(idle)
			defer timer.Stop()
			for {
				select {
				case <-activity:
					if !timer.Stop() {
						select {
						case <-timer.C:
						default:
						}
					}
					timer.Reset(idle)
				case <-timer.C:
					closeBoth()
					return
				case <-done:
					return
				}
			}
		}()
	}

	touch := func() {
		if activity == nil {
			return
		}
		select {
		case activity <- struct{}{}:
		default:
		}
	}

	var wg sync.WaitGroup
	wg.Add(2)
	copySide := func(dst, src PacketStream) {
		defer wg.Done()
		for {
			pkt, err := src.ReadPacket()
			if err != nil {
				closeBoth()
				return
			}
			touch()
			if err := dst.WritePacket(pkt); err != nil {
				closeBoth()
				return
			}
			touch()
		}
	}
	go copySide(a, b)
	go copySide(b, a)

	wg.Wait()
	close(done)
	closeBoth()
}

type framedPacketStream struct {
	rwc       io.ReadWriteCloser
	readMu    sync.Mutex
	writeMu   sync.Mutex
	closeOnce sync.Once
	closeErr  error
}

var _ PacketStream = (*framedPacketStream)(nil)

func newFramedPacketStream(rwc io.ReadWriteCloser) *framedPacketStream {
	return &framedPacketStream{rwc: rwc}
}

func (f *framedPacketStream) ReadPacket() ([]byte, error) {
	f.readMu.Lock()
	defer f.readMu.Unlock()

	var hdr [2]byte
	if _, err := io.ReadFull(f.rwc, hdr[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(hdr[:]))
	if n > maxUDPPacketBytes {
		return nil, fmt.Errorf("packet size %d exceeds max %d", n, maxUDPPacketBytes)
	}
	buf := make([]byte, n)
	if n > 0 {
		if _, err := io.ReadFull(f.rwc, buf); err != nil {
			return nil, err
		}
	}
	return buf, nil
}

func (f *framedPacketStream) WritePacket(pkt []byte) error {
	if len(pkt) > maxUDPPacketBytes {
		return fmt.Errorf("packet size %d exceeds max %d", len(pkt), maxUDPPacketBytes)
	}
	frame := make([]byte, 2+len(pkt))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(pkt)))
	copy(frame[2:], pkt)

	f.writeMu.Lock()
	defer f.writeMu.Unlock()
	written := 0
	for written < len(frame) {
		n, err := f.rwc.Write(frame[written:])
		written += n
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}

func (f *framedPacketStream) Close() error {
	f.closeOnce.Do(func() {
		if f.rwc != nil {
			f.closeErr = f.rwc.Close()
		}
	})
	return f.closeErr
}

// --- Raw TCP CtrlConn (b1) ---

type rawCtrlConn struct {
	conn      net.Conn
	br        *bufio.Reader
	writeCh   chan writeReq
	done      chan struct{}
	closeOnce sync.Once

	readMu sync.Mutex
}

var _ CtrlConn = (*rawCtrlConn)(nil)

func newRawCtrlConn(conn net.Conn) *rawCtrlConn {
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(PingInterval)
	}
	_ = conn.SetReadDeadline(time.Now().Add(PongTimeout))
	c := &rawCtrlConn{
		conn:    conn,
		br:      bufio.NewReader(conn),
		writeCh: make(chan writeReq, 1),
		done:    make(chan struct{}),
	}
	go c.writeLoop()
	return c
}

func (c *rawCtrlConn) writeLoop() {
	ticker := time.NewTicker(PingInterval)
	defer ticker.Stop()

	for {
		select {
		case <-c.done:
			return
		case req := <-c.writeCh:
			err := c.writeNow(req.data)
			req.errCh <- err
			if err != nil {
				_ = c.Close()
				return
			}
		case <-ticker.C:
			// direct write: writeLoop is the only writer, queueing could deadlock
			if err := c.writeHeartbeat(OpPing); err != nil {
				_ = c.Close()
				return
			}
		}
	}
}

func (c *rawCtrlConn) writeNow(data []byte) error {
	_ = c.conn.SetWriteDeadline(time.Now().Add(WriteTimeout))
	_, err := c.conn.Write(data)
	return err
}

func (c *rawCtrlConn) writeHeartbeat(op string) error {
	raw, err := json.Marshal(CtrlMsg{Op: op})
	if err != nil {
		return err
	}
	return c.writeNow(append(raw, '\n'))
}

func (c *rawCtrlConn) send(data []byte) error {
	return sendQueued(c.writeCh, c.done, writeReq{
		data:  data,
		errCh: make(chan error, 1),
	})
}

func (c *rawCtrlConn) WriteCtrl(msg CtrlMsg) error {
	raw, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return c.send(raw)
}

func decodeCtrlLine(line []byte, respond func(CtrlMsg) error) (CtrlMsg, bool, error) {
	var msg CtrlMsg
	if err := json.Unmarshal(line, &msg); err != nil {
		return CtrlMsg{}, false, fmt.Errorf("decode control message: %w", err)
	}
	switch msg.Op {
	case OpPing:
		if respond != nil {
			if err := respond(CtrlMsg{Op: OpPong}); err != nil {
				return CtrlMsg{}, false, err
			}
		}
		return CtrlMsg{}, false, nil
	case OpPong:
		return CtrlMsg{}, false, nil
	default:
		return msg, true, nil
	}
}

func (c *rawCtrlConn) ReadCtrl() (CtrlMsg, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	for {
		line, err := c.br.ReadBytes('\n')
		if err != nil {
			return CtrlMsg{}, err
		}
		_ = c.conn.SetReadDeadline(time.Now().Add(PongTimeout))
		if msg, ok, err := decodeCtrlLine(line, c.WriteCtrl); err != nil {
			return CtrlMsg{}, err
		} else if ok {
			return msg, nil
		}
	}
}

func (c *rawCtrlConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		close(c.done)
		err = c.conn.Close()
	})
	return err
}

func (c *rawCtrlConn) Done() <-chan struct{} {
	return c.done
}

// --- Raw TCP Wire Types (b1) ---

const (
	rawOpProbe  = "probe"
	rawOpStatus = "status"
	rawOpExpose = "expose"
	rawOpUse    = "use"
	rawOpData   = "data"

	rawMagic = "\x89MT1"

	rawHandshakeTimeout = 10 * time.Second
	rawMaxRequestBytes  = 4096
)

type rawRequest struct {
	Op      string      `json:"op"`
	Token   string      `json:"token"`
	Kind    ServiceKind `json:"kind,omitempty"`
	Service string      `json:"service,omitempty"`
	Port    string      `json:"port,omitempty"`
	ConnID  string      `json:"conn_id,omitempty"`
}

type rawStatusReply struct {
	Op       string        `json:"op"`
	Services []ServiceInfo `json:"services"`
}

type rawReply struct {
	Op       string        `json:"op"`
	Error    string        `json:"error,omitempty"`
	Services []ServiceInfo `json:"services,omitempty"`
}

// --- Raw UDP Wire Types (b1) ---

const (
	udpMagic = "\x89MU1"

	udpPktProbe     byte = 0x01
	udpPktOpenUse   byte = 0x02
	udpPktOpenData  byte = 0x03
	udpPktData      byte = 0x04
	udpPktKeepalive byte = 0x05
	udpPktClose     byte = 0x06
	udpPktError     byte = 0x07

	udpSessionIDSize   = 16
	udpHeaderSize      = len(udpMagic) + 1
	udpDataHeaderSize  = udpHeaderSize + udpSessionIDSize
	udpMaxControlBytes = 4096
)

type udpOpenReq struct {
	Token   string `json:"token"`
	ReqID   string `json:"req_id,omitempty"`
	Service string `json:"service,omitempty"`
	ConnID  string `json:"conn_id,omitempty"`
}

type udpOpenReply struct {
	Op        string `json:"op"`
	ReqID     string `json:"req_id,omitempty"`
	SessionID string `json:"session_id,omitempty"`
	Service   string `json:"service,omitempty"`
	Error     string `json:"error,omitempty"`
}

func encodeUDPControlPacket(pktType byte, payload any) ([]byte, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	if len(raw) > udpMaxControlBytes {
		return nil, fmt.Errorf("udp control payload size %d exceeds max %d", len(raw), udpMaxControlBytes)
	}
	buf := make([]byte, udpHeaderSize+len(raw))
	copy(buf[:len(udpMagic)], udpMagic)
	buf[len(udpMagic)] = pktType
	copy(buf[udpHeaderSize:], raw)
	return buf, nil
}

func encodeUDPSessionPacket(pktType byte, sid [udpSessionIDSize]byte, payload []byte) ([]byte, error) {
	if len(payload) > maxUDPPacketBytes {
		return nil, fmt.Errorf("packet size %d exceeds max %d", len(payload), maxUDPPacketBytes)
	}
	buf := make([]byte, udpDataHeaderSize+len(payload))
	copy(buf[:len(udpMagic)], udpMagic)
	buf[len(udpMagic)] = pktType
	copy(buf[udpHeaderSize:udpDataHeaderSize], sid[:])
	copy(buf[udpDataHeaderSize:], payload)
	return buf, nil
}

func decodeUDPPacket(pkt []byte) (byte, []byte, bool) {
	if len(pkt) < udpHeaderSize || string(pkt[:len(udpMagic)]) != udpMagic {
		return 0, nil, false
	}
	return pkt[len(udpMagic)], pkt[udpHeaderSize:], true
}

func decodeUDPControlReq(body []byte) (udpOpenReq, error) {
	if len(body) > udpMaxControlBytes {
		return udpOpenReq{}, fmt.Errorf("udp control request too large (%d bytes)", len(body))
	}
	var req udpOpenReq
	if err := json.Unmarshal(body, &req); err != nil {
		return udpOpenReq{}, fmt.Errorf("decode udp control request: %w", err)
	}
	return req, nil
}

func decodeUDPControlReply(body []byte) (udpOpenReply, error) {
	if len(body) > udpMaxControlBytes {
		return udpOpenReply{}, fmt.Errorf("udp control reply too large (%d bytes)", len(body))
	}
	var reply udpOpenReply
	if err := json.Unmarshal(body, &reply); err != nil {
		return udpOpenReply{}, fmt.Errorf("decode udp control reply: %w", err)
	}
	return reply, nil
}

func decodeUDPSessionPacket(body []byte) ([udpSessionIDSize]byte, []byte, bool) {
	var sid [udpSessionIDSize]byte
	if len(body) < udpSessionIDSize {
		return sid, nil, false
	}
	copy(sid[:], body[:udpSessionIDSize])
	return sid, body[udpSessionIDSize:], true
}

func parseUDPSessionID(s string) ([udpSessionIDSize]byte, error) {
	var sid [udpSessionIDSize]byte
	raw, err := hex.DecodeString(s)
	if err != nil {
		return sid, fmt.Errorf("invalid udp session id: %w", err)
	}
	if len(raw) != udpSessionIDSize {
		return sid, fmt.Errorf("invalid udp session id length %d", len(raw))
	}
	copy(sid[:], raw)
	return sid, nil
}

func formatUDPSessionID(sid [udpSessionIDSize]byte) string {
	return hex.EncodeToString(sid[:])
}

// --- HTTP(S) Long-Poll Wire & Stream (b3) ---

const (
	lpChunkBytes       = 32 * 1024
	lpStreamDepth      = 64
	lpMaxPushBytes     = 1 << 20
	lpMaxPollBytes     = 1 << 20
	lpMaxCtrlLineBytes = 64 * 1024
)

type lpOpenReply struct {
	Op      string `json:"op"`
	SID     string `json:"sid,omitempty"`
	Service string `json:"service,omitempty"`
	Error   string `json:"error,omitempty"`
}

type lpStream struct {
	chunks    chan []byte
	done      chan struct{}
	closeOnce sync.Once

	mu      sync.Mutex
	pending []byte
}

func newLPStream() *lpStream {
	return &lpStream{
		chunks: make(chan []byte, lpStreamDepth),
		done:   make(chan struct{}),
	}
}

func (st *lpStream) Write(b []byte) (int, error) {
	if len(b) == 0 {
		select {
		case <-st.done:
			return 0, io.ErrClosedPipe
		default:
			return 0, nil
		}
	}
	written := 0
	for written < len(b) {
		n := len(b) - written
		if n > lpChunkBytes {
			n = lpChunkBytes
		}
		chunk := make([]byte, n)
		copy(chunk, b[written:written+n])
		select {
		case st.chunks <- chunk:
			written += n
		case <-st.done:
			return written, io.ErrClosedPipe
		}
	}
	return written, nil
}

func (st *lpStream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		select {
		case <-st.done:
			return 0, io.EOF
		default:
			return 0, nil
		}
	}
	if n := st.takePending(p); n > 0 {
		return n, nil
	}
	select {
	case chunk := <-st.chunks:
		return st.takeChunk(p, chunk), nil
	case <-st.done:
		select {
		case chunk := <-st.chunks:
			return st.takeChunk(p, chunk), nil
		default:
			return 0, io.EOF
		}
	}
}

func (st *lpStream) popUpTo(max int) []byte {
	if max <= 0 {
		return nil
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if len(st.pending) > 0 {
		n := len(st.pending)
		if n > max {
			n = max
		}
		out := st.pending[:n]
		st.pending = st.pending[n:]
		return out
	}
	select {
	case c := <-st.chunks:
		if len(c) <= max {
			return c
		}
		st.pending = c[max:]
		return c[:max]
	default:
		return nil
	}
}

func (st *lpStream) takeChunk(p []byte, chunk []byte) int {
	st.mu.Lock()
	defer st.mu.Unlock()
	n := copy(p, chunk)
	if n < len(chunk) {
		st.pending = chunk[n:]
	}
	return n
}

func (st *lpStream) takePending(p []byte) int {
	st.mu.Lock()
	defer st.mu.Unlock()
	if len(st.pending) == 0 {
		return 0
	}
	n := copy(p, st.pending)
	st.pending = st.pending[n:]
	return n
}

func (st *lpStream) Close() error {
	st.closeOnce.Do(func() { close(st.done) })
	return nil
}

type lpLineReader struct {
	r       io.Reader
	buf     []byte
	respond func(CtrlMsg) error
}

func (lr *lpLineReader) next() (CtrlMsg, error) {
	for {
		if idx := bytes.IndexByte(lr.buf, '\n'); idx >= 0 {
			line := lr.buf[:idx]
			lr.buf = lr.buf[idx+1:]
			if msg, ok, err := decodeCtrlLine(line, lr.respond); err != nil {
				return CtrlMsg{}, err
			} else if ok {
				return msg, nil
			}
			continue
		}
		if len(lr.buf) > lpMaxCtrlLineBytes {
			return CtrlMsg{}, errors.New("control line too long")
		}
		var tmp [4096]byte
		n, err := lr.r.Read(tmp[:])
		lr.buf = append(lr.buf, tmp[:n]...)
		if err != nil {
			return CtrlMsg{}, err
		}
	}
}

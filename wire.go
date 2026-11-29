package main

import (
	"context"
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

	PingInterval      = 30 * time.Second
	PongTimeout       = 90 * time.Second
	WriteTimeout      = 10 * time.Second
	BridgeWaitTimeout = 10 * time.Second
)

var (
	ErrNotImplemented = errors.New("transport not implemented")
	ErrUnauthorized   = errors.New("unauthorized")
	ErrServiceOffline = errors.New("service offline")
	ErrServiceExists  = errors.New("service already exists")
)

type CtrlMsg struct {
	Op      string `json:"op"`
	ConnID  string `json:"conn_id,omitempty"`
	Service string `json:"service,omitempty"`
	Error   string `json:"error,omitempty"`
}

type ServiceInfo struct {
	Name        string    `json:"name"`
	SourcePort  int       `json:"source_port"`
	ConnectedAt time.Time `json:"connected_at"`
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

// --- Safe WebSocket Stream ---

type wsWriteReq struct {
	msgType int
	data    []byte
	errCh   chan error
}

type SafeWS struct {
	conn      *websocket.Conn
	writeCh   chan wsWriteReq
	done      chan struct{}
	closeOnce sync.Once

	readMu sync.Mutex
	reader io.Reader
}

var (
	_ CtrlConn           = (*SafeWS)(nil)
	_ io.ReadWriteCloser = (*SafeWS)(nil)
)

func NewSafeWS(conn *websocket.Conn) *SafeWS {
	_ = conn.SetReadDeadline(time.Now().Add(PongTimeout))
	conn.SetPongHandler(func(string) error {
		return conn.SetReadDeadline(time.Now().Add(PongTimeout))
	})
	s := &SafeWS{
		conn:    conn,
		writeCh: make(chan wsWriteReq, 1),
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
	req := wsWriteReq{
		msgType: msgType,
		data:    data,
		errCh:   make(chan error, 1),
	}
	select {
	case s.writeCh <- req:
	case <-s.done:
		return net.ErrClosed
	}
	select {
	case err := <-req.errCh:
		return err
	case <-s.done:
		select {
		case err := <-req.errCh:
			return err
		default:
			return net.ErrClosed
		}
	}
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
				limited := io.LimitReader(r, 4096)
				raw, readErr := io.ReadAll(limited)
				if readErr != nil {
					return 0, readErr
				}
				var msg CtrlMsg
				if jsonErr := json.Unmarshal(raw, &msg); jsonErr == nil && msg.Op == OpError {
					if msg.Error != "" {
						return 0, fmt.Errorf("remote error: %s", msg.Error)
					}
					return 0, errors.New("remote error")
				}
				return 0, fmt.Errorf("unexpected text frame in binary stream: %s", strings.TrimSpace(string(raw)))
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

package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/gorilla/websocket"
)

// --- Transport Interface & Registry ---

type ServiceKind string

const (
	KindTCP ServiceKind = "tcp"
	KindUDP ServiceKind = "udp"
)

const transportRequestTimeout = 10 * time.Second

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

// --- b1: Raw TCP & UDP (stub) ---

type rawTCPAdapter struct{}

func (rawTCPAdapter) ID() string                     { return "tcp" }
func (rawTCPAdapter) Tier() string                   { return "b1" }
func (rawTCPAdapter) Supports(kind ServiceKind) bool { return kind == KindTCP }
func (rawTCPAdapter) Implemented() bool              { return false }
func (rawTCPAdapter) Detect(context.Context, string, string) error {
	return ErrNotImplemented
}
func (rawTCPAdapter) FetchStatus(context.Context, string, string) ([]ServiceInfo, error) {
	return nil, ErrNotImplemented
}
func (rawTCPAdapter) DialEndpoint(context.Context, string, string, url.Values) (CtrlConn, error) {
	return nil, ErrNotImplemented
}
func (rawTCPAdapter) DialUseStream(context.Context, string, string, string) (io.ReadWriteCloser, error) {
	return nil, ErrNotImplemented
}
func (rawTCPAdapter) DialStream(context.Context, string, string, url.Values) (io.ReadWriteCloser, error) {
	return nil, ErrNotImplemented
}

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

func (a wsAdapter) httpURL(server, path string, query url.Values) string {
	scheme := "http"
	if a.useTLS {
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

func (a wsAdapter) FetchStatus(ctx context.Context, server, token string) ([]ServiceInfo, error) {
	q := url.Values{}
	q.Set("token", token)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.httpURL(server, "/status", q), nil)
	if err != nil {
		return nil, err
	}
	client := a.newHTTPClient()
	defer client.CloseIdleConnections()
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

// --- b3: HTTP(S) Long-Poll (stub) ---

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
func (httpLongPollAdapter) Implemented() bool { return false }
func (httpLongPollAdapter) Detect(context.Context, string, string) error {
	return ErrNotImplemented
}
func (httpLongPollAdapter) FetchStatus(context.Context, string, string) ([]ServiceInfo, error) {
	return nil, ErrNotImplemented
}
func (httpLongPollAdapter) DialEndpoint(context.Context, string, string, url.Values) (CtrlConn, error) {
	return nil, ErrNotImplemented
}
func (httpLongPollAdapter) DialUseStream(context.Context, string, string, string) (io.ReadWriteCloser, error) {
	return nil, ErrNotImplemented
}
func (httpLongPollAdapter) DialStream(context.Context, string, string, url.Values) (io.ReadWriteCloser, error) {
	return nil, ErrNotImplemented
}

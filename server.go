package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

// --- Server Types & Lifecycle ---

type ServerOptions struct {
	Port     string
	Token    string
	CertFile string
	KeyFile  string
}

type registeredService struct {
	ctrl        CtrlConn
	sourcePort  int
	connectedAt time.Time
}

type pendingSlot struct {
	mu     sync.Mutex
	closed bool
	ready  chan *SafeWS
}

func newPendingSlot() *pendingSlot {
	return &pendingSlot{
		ready: make(chan *SafeWS, 1),
	}
}

func (p *pendingSlot) deliver(ws *SafeWS) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return false
	}
	select {
	case p.ready <- ws:
		p.closed = true
		return true
	default:
		return false
	}
}

func (p *pendingSlot) cancel() *SafeWS {
	p.mu.Lock()
	if !p.closed {
		p.closed = true
		close(p.ready)
	}
	p.mu.Unlock()

	select {
	case ws, ok := <-p.ready:
		if ok {
			return ws
		}
	default:
	}
	return nil
}

type tunnelServer struct {
	ctx      context.Context
	token    string
	upgrader websocket.Upgrader

	mu       sync.Mutex
	closing  bool
	registry map[string]*registeredService
	pending  map[string]*pendingSlot
	activeWS map[*SafeWS]struct{}

	wg sync.WaitGroup
}

func newTunnelServer(ctx context.Context, token string) *tunnelServer {
	return &tunnelServer{
		ctx:   ctx,
		token: token,
		upgrader: websocket.Upgrader{
			HandshakeTimeout: 10 * time.Second,
			CheckOrigin:      func(*http.Request) bool { return true },
		},
		registry: make(map[string]*registeredService),
		pending:  make(map[string]*pendingSlot),
		activeWS: make(map[*SafeWS]struct{}),
	}
}

func RunServer(ctx context.Context, opts ServerOptions) error {
	port, err := resolveServerPort(opts.Port)
	if err != nil {
		return err
	}

	token := strings.TrimSpace(opts.Token)
	if token == "" {
		token, err = generateHexToken(16)
		if err != nil {
			return fmt.Errorf("generate token: %w", err)
		}
		fmt.Printf("Generated token: %s\n", token)
	}

	cert, err := loadOrGenerateCert(opts.CertFile, opts.KeyFile)
	if err != nil {
		return err
	}

	baseLn, err := net.Listen("tcp", ":"+strconv.Itoa(port))
	if err != nil {
		return fmt.Errorf("listen :%d: %w", port, err)
	}

	mux := newPeekMux(baseLn)
	srv := newTunnelServer(ctx, token)

	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"http/1.1"},
	}
	tlsSrv := &http.Server{
		Handler:           srv,
		ReadHeaderTimeout: 10 * time.Second,
		TLSNextProto:      make(map[string]func(*http.Server, *tls.Conn, http.Handler)),
	}
	httpSrv := &http.Server{
		Handler:           srv,
		ReadHeaderTimeout: 10 * time.Second,
	}

	fmt.Printf("morphtun server listening on %s (TLS + HTTP)\n", baseLn.Addr().String())

	errCh := make(chan error, 3)
	mux.wg.Add(1)
	go func() {
		defer mux.wg.Done()
		if err := mux.serve(); err != nil && !errors.Is(err, net.ErrClosed) {
			errCh <- fmt.Errorf("accept loop: %w", err)
		}
	}()
	go func() {
		if err := tlsSrv.Serve(tls.NewListener(mux.tlsLn, tlsCfg)); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			errCh <- fmt.Errorf("tls server: %w", err)
		}
	}()
	go func() {
		if err := httpSrv.Serve(mux.httpLn); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			errCh <- fmt.Errorf("http server: %w", err)
		}
	}()

	var runErr error
	select {
	case <-ctx.Done():
	case runErr = <-errCh:
	}

	srv.closeAll()

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = tlsSrv.Shutdown(shutdownCtx)
	_ = httpSrv.Shutdown(shutdownCtx)
	_ = mux.Close()

	mux.wg.Wait()
	mux.drainQueues()
	srv.wg.Wait()

	return runErr
}

// --- Port, Token & TLS Setup ---

func resolveServerPort(flagPort string) (int, error) {
	raw := strings.TrimSpace(flagPort)
	if raw == "" {
		raw = strings.TrimSpace(os.Getenv("SERVER_PORT"))
	}
	if raw == "" {
		raw = strings.TrimSpace(os.Getenv("PORT"))
	}
	if raw == "" {
		raw = "8080"
	}
	port, err := parsePortInt(raw)
	if err != nil {
		return 0, fmt.Errorf("invalid server port: %w", err)
	}
	return port, nil
}

func generateHexToken(numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func loadOrGenerateCert(certFile, keyFile string) (tls.Certificate, error) {
	certFile = strings.TrimSpace(certFile)
	keyFile = strings.TrimSpace(keyFile)
	if (certFile == "") != (keyFile == "") {
		return tls.Certificate{}, errors.New("both --cert and --key must be provided together")
	}
	if certFile != "" {
		cert, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return tls.Certificate{}, fmt.Errorf("load TLS certificate: %w", err)
		}
		return cert, nil
	}
	return selfCert()
}

func selfCert() (tls.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("generate ECDSA key: %w", err)
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("generate certificate serial: %w", err)
	}
	now := time.Now()
	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: "morphtun",
		},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	derBytes, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("create self-signed certificate: %w", err)
	}
	return tls.Certificate{
		Certificate: [][]byte{derBytes},
		PrivateKey:  priv,
	}, nil
}

func checkToken(got, want string) bool {
	if got == "" || want == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

// --- HTTP & WebSocket Handlers ---

func (s *tunnelServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !checkToken(r.URL.Query().Get("token"), s.token) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	switch r.URL.Path {
	case "/status":
		s.handleStatus(w, r)
	case "/expose":
		s.handleExpose(w, r)
	case "/use":
		s.handleUse(w, r)
	case "/data":
		s.handleData(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (s *tunnelServer) trackWS(ws *SafeWS) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closing {
		return false
	}
	s.activeWS[ws] = struct{}{}
	return true
}

func (s *tunnelServer) untrackWS(ws *SafeWS) {
	s.mu.Lock()
	delete(s.activeWS, ws)
	s.mu.Unlock()
}

func (s *tunnelServer) failPending(connID string) {
	s.mu.Lock()
	slot, ok := s.pending[connID]
	if ok {
		delete(s.pending, connID)
	}
	s.mu.Unlock()
	if ok {
		if ws := slot.cancel(); ws != nil {
			s.untrackWS(ws)
			_ = ws.Close()
		}
	}
}

func (s *tunnelServer) closeAll() {
	s.mu.Lock()
	s.closing = true
	active := make([]*SafeWS, 0, len(s.activeWS))
	for ws := range s.activeWS {
		active = append(active, ws)
	}
	ctrls := make([]CtrlConn, 0, len(s.registry))
	for name, entry := range s.registry {
		if entry != nil && entry.ctrl != nil {
			ctrls = append(ctrls, entry.ctrl)
		}
		delete(s.registry, name)
	}
	slots := make([]*pendingSlot, 0, len(s.pending))
	for id, slot := range s.pending {
		slots = append(slots, slot)
		delete(s.pending, id)
	}
	s.mu.Unlock()

	for _, slot := range slots {
		if ws := slot.cancel(); ws != nil {
			s.untrackWS(ws)
			_ = ws.Close()
		}
	}
	for _, ctrl := range ctrls {
		_ = ctrl.Close()
	}
	for _, ws := range active {
		_ = ws.Close()
	}
}

func (s *tunnelServer) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	s.mu.Lock()
	services := make([]ServiceInfo, 0, len(s.registry))
	for name, entry := range s.registry {
		services = append(services, ServiceInfo{
			Name:        name,
			SourcePort:  entry.sourcePort,
			ConnectedAt: entry.connectedAt,
		})
	}
	s.mu.Unlock()

	sort.Slice(services, func(i, j int) bool {
		return services[i].Name < services[j].Name
	})

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(StatusResponse{Services: services})
}

func (s *tunnelServer) handleExpose(w http.ResponseWriter, r *http.Request) {
	s.wg.Add(1)
	defer s.wg.Done()

	name := r.URL.Query().Get("service")
	if err := validateServiceName(name); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	port, err := parsePortInt(r.URL.Query().Get("port"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	conn, err := s.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	sws := NewSafeWS(conn)
	if !s.trackWS(sws) {
		_ = sws.Close()
		return
	}
	defer func() {
		s.untrackWS(sws)
		_ = sws.Close()
	}()

	entry := &registeredService{
		ctrl:        sws,
		sourcePort:  port,
		connectedAt: time.Now().UTC(),
	}

	s.mu.Lock()
	if s.closing {
		s.mu.Unlock()
		return
	}
	if _, exists := s.registry[name]; exists {
		s.mu.Unlock()
		_ = sws.WriteCtrl(CtrlMsg{
			Op:    OpError,
			Error: "service already exists: " + name,
		})
		_ = sws.Close()
		return
	}
	s.registry[name] = entry
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		if s.registry[name] == entry {
			delete(s.registry, name)
		}
		s.mu.Unlock()
	}()

	if err := sws.WriteCtrl(CtrlMsg{Op: OpWelcome, Service: name}); err != nil {
		return
	}

	for {
		if _, err := sws.ReadCtrl(); err != nil {
			return
		}
	}
}

func (s *tunnelServer) handleUse(w http.ResponseWriter, r *http.Request) {
	s.wg.Add(1)
	defer s.wg.Done()

	service := r.URL.Query().Get("service")

	conn, err := s.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	userWS := NewSafeWS(conn)
	if !s.trackWS(userWS) {
		_ = userWS.Close()
		return
	}
	defer func() {
		s.untrackWS(userWS)
		_ = userWS.Close()
	}()

	if service == "" {
		_ = userWS.WriteCtrl(CtrlMsg{
			Op:    OpError,
			Error: "missing service parameter",
		})
		_ = userWS.Close()
		return
	}
	if err := validateServiceName(service); err != nil {
		_ = userWS.WriteCtrl(CtrlMsg{
			Op:    OpError,
			Error: err.Error(),
		})
		_ = userWS.Close()
		return
	}

	s.mu.Lock()
	if s.closing {
		s.mu.Unlock()
		return
	}
	entry, ok := s.registry[service]
	s.mu.Unlock()

	if !ok || entry == nil {
		_ = userWS.WriteCtrl(CtrlMsg{
			Op:      OpError,
			Service: service,
			Error:   "service offline: " + service,
		})
		_ = userWS.Close()
		return
	}

	if err := userWS.WriteCtrl(CtrlMsg{Op: OpOK, Service: service}); err != nil {
		return
	}

	connID, err := generateHexToken(16)
	if err != nil {
		return
	}

	slot := newPendingSlot()
	s.mu.Lock()
	if s.closing {
		s.mu.Unlock()
		return
	}
	s.pending[connID] = slot
	s.mu.Unlock()

	cleanupPending := func() {
		s.failPending(connID)
		if ws := slot.cancel(); ws != nil {
			s.untrackWS(ws)
			_ = ws.Close()
		}
	}

	if err := entry.ctrl.WriteCtrl(CtrlMsg{
		Op:      OpOpen,
		ConnID:  connID,
		Service: service,
	}); err != nil {
		cleanupPending()
		return
	}

	timer := time.NewTimer(BridgeWaitTimeout)
	defer timer.Stop()

	var dataWS *SafeWS
	select {
	case ws, ok := <-slot.ready:
		if !ok || ws == nil {
			return
		}
		dataWS = ws
	case <-timer.C:
		cleanupPending()
		return
	case <-s.ctx.Done():
		cleanupPending()
		return
	case <-userWS.Done():
		cleanupPending()
		return
	}

	defer func() {
		s.untrackWS(dataWS)
		_ = dataWS.Close()
	}()

	if s.ctx.Err() != nil {
		return
	}

	Bridge(s.ctx, userWS, dataWS)
}

func (s *tunnelServer) handleData(w http.ResponseWriter, r *http.Request) {
	s.wg.Add(1)
	defer s.wg.Done()

	connID := r.URL.Query().Get("conn_id")
	conn, err := s.upgrader.Upgrade(w, r, nil)
	if err != nil {
		if connID != "" {
			s.failPending(connID)
		}
		return
	}

	dataWS := NewSafeWS(conn)
	if !s.trackWS(dataWS) {
		_ = dataWS.Close()
		return
	}

	if connID == "" {
		s.untrackWS(dataWS)
		_ = dataWS.Close()
		return
	}

	s.mu.Lock()
	slot, ok := s.pending[connID]
	if ok {
		delete(s.pending, connID)
	}
	s.mu.Unlock()

	if !ok {
		s.untrackWS(dataWS)
		_ = dataWS.Close()
		return
	}

	if !slot.deliver(dataWS) {
		s.untrackWS(dataWS)
		_ = dataWS.Close()
		return
	}
}

// --- Single-Port Peek Multiplexer ---

type peekedConn struct {
	net.Conn
	first    byte
	hasFirst bool
}

func (c *peekedConn) Read(p []byte) (int, error) {
	if c.hasFirst && len(p) > 0 {
		p[0] = c.first
		c.hasFirst = false
		return 1, nil
	}
	return c.Conn.Read(p)
}

type chanListener struct {
	addr      net.Addr
	ch        chan net.Conn
	done      chan struct{}
	closeOnce sync.Once
}

func newChanListener(addr net.Addr) *chanListener {
	return &chanListener{
		addr: addr,
		ch:   make(chan net.Conn, 64),
		done: make(chan struct{}),
	}
}

func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case conn := <-l.ch:
		return conn, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *chanListener) Close() error {
	l.closeOnce.Do(func() {
		close(l.done)
	})
	return nil
}

func (l *chanListener) Addr() net.Addr {
	return l.addr
}

func (l *chanListener) drain() {
	for {
		select {
		case c := <-l.ch:
			_ = c.Close()
		default:
			return
		}
	}
}

type peekMux struct {
	baseLn    net.Listener
	tlsLn     *chanListener
	httpLn    *chanListener
	done      chan struct{}
	closeOnce sync.Once
	wg        sync.WaitGroup

	peekMu  sync.Mutex
	peeking map[net.Conn]struct{}
}

func newPeekMux(baseLn net.Listener) *peekMux {
	addr := baseLn.Addr()
	return &peekMux{
		baseLn:  baseLn,
		tlsLn:   newChanListener(addr),
		httpLn:  newChanListener(addr),
		done:    make(chan struct{}),
		peeking: make(map[net.Conn]struct{}),
	}
}

func (m *peekMux) serve() error {
	for {
		conn, err := m.baseLn.Accept()
		if err != nil {
			select {
			case <-m.done:
				return net.ErrClosed
			default:
				return err
			}
		}
		select {
		case <-m.done:
			_ = conn.Close()
			return net.ErrClosed
		default:
		}
		m.wg.Add(1)
		go m.handleConn(conn)
	}
}

func (m *peekMux) trackPeeking(conn net.Conn) bool {
	m.peekMu.Lock()
	defer m.peekMu.Unlock()
	select {
	case <-m.done:
		return false
	default:
	}
	m.peeking[conn] = struct{}{}
	return true
}

func (m *peekMux) untrackPeeking(conn net.Conn) {
	m.peekMu.Lock()
	delete(m.peeking, conn)
	m.peekMu.Unlock()
}

func (m *peekMux) handleConn(conn net.Conn) {
	defer m.wg.Done()

	if !m.trackPeeking(conn) {
		_ = conn.Close()
		return
	}

	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	var b [1]byte
	_, err := io.ReadFull(conn, b[:])
	m.untrackPeeking(conn)
	if err != nil {
		_ = conn.Close()
		return
	}
	_ = conn.SetReadDeadline(time.Time{})

	pc := &peekedConn{
		Conn:     conn,
		first:    b[0],
		hasFirst: true,
	}

	var target *chanListener
	switch {
	case b[0] == 0x16:
		target = m.tlsLn
	case b[0] >= 0x20 && b[0] <= 0x7e:
		target = m.httpLn
	default:
		_ = conn.Close()
		return
	}

	select {
	case target.ch <- pc:
	case <-target.done:
		_ = conn.Close()
	case <-m.done:
		_ = conn.Close()
	}
}

func (m *peekMux) Close() error {
	var err error
	m.closeOnce.Do(func() {
		close(m.done)
		err = m.baseLn.Close()
		_ = m.tlsLn.Close()
		_ = m.httpLn.Close()

		m.peekMu.Lock()
		for conn := range m.peeking {
			_ = conn.Close()
			delete(m.peeking, conn)
		}
		m.peekMu.Unlock()
	})
	return err
}

func (m *peekMux) drainQueues() {
	m.tlsLn.drain()
	m.httpLn.drain()
}

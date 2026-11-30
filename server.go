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
	"sync/atomic"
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
	kind        ServiceKind
	sourcePort  int
	connectedAt time.Time
}

type bridgedConn struct {
	stream io.ReadWriteCloser
	packet PacketStream
}

func (b bridgedConn) untrack(s *tunnelServer) {
	if b.stream != nil {
		s.untrackConn(b.stream)
	}
	if b.packet != nil {
		s.untrackConn(b.packet)
	}
}

func (b bridgedConn) close() {
	if b.packet != nil {
		_ = b.packet.Close()
	}
	if b.stream != nil {
		_ = b.stream.Close()
	}
}

type pendingSlot struct {
	kind   ServiceKind
	mu     sync.Mutex
	closed bool
	ready  chan bridgedConn
}

func newPendingSlot(kind ServiceKind) *pendingSlot {
	return &pendingSlot{
		kind:  normalizeKind(kind),
		ready: make(chan bridgedConn, 1),
	}
}

func (p *pendingSlot) deliver(conn bridgedConn) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return false
	}
	select {
	case p.ready <- conn:
		p.closed = true
		return true
	default:
		return false
	}
}

func (p *pendingSlot) cancel() (bridgedConn, bool) {
	p.mu.Lock()
	if !p.closed {
		p.closed = true
		close(p.ready)
	}
	p.mu.Unlock()

	select {
	case conn, ok := <-p.ready:
		if ok {
			return conn, true
		}
	default:
	}
	return bridgedConn{}, false
}

type tunnelServer struct {
	ctx      context.Context
	token    string
	upgrader websocket.Upgrader

	mu             sync.Mutex
	closing        bool
	registry       map[string]*registeredService
	pending        map[string]*pendingSlot
	activeConns    map[io.Closer]struct{}
	lpSessions     map[string]*lpSession
	udpSessions    map[[udpSessionIDSize]byte]*udpServerSession
	udpReqCache    map[string]udpReqCacheEntry
	udpReqInflight map[string]struct{}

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
		registry:       make(map[string]*registeredService),
		pending:        make(map[string]*pendingSlot),
		activeConns:    make(map[io.Closer]struct{}),
		lpSessions:     make(map[string]*lpSession),
		udpSessions:    make(map[[udpSessionIDSize]byte]*udpServerSession),
		udpReqCache:    make(map[string]udpReqCacheEntry),
		udpReqInflight: make(map[string]struct{}),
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

	actualPort := port
	if tcpAddr, ok := baseLn.Addr().(*net.TCPAddr); ok && tcpAddr.Port > 0 {
		actualPort = tcpAddr.Port
	}
	udpLn, udpErr := net.ListenPacket("udp", ":"+strconv.Itoa(actualPort))
	if udpErr != nil {
		fmt.Fprintf(os.Stderr, "warning: udp listen :%d failed: %v\n", actualPort, udpErr)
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

	errCh := make(chan error, 4)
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
	mux.wg.Add(1)
	go func() {
		defer mux.wg.Done()
		for {
			conn, err := mux.rawLn.Accept()
			if err != nil {
				if !errors.Is(err, net.ErrClosed) {
					errCh <- fmt.Errorf("raw accept loop: %w", err)
				}
				return
			}
			srv.wg.Add(1)
			go srv.serveRaw(conn)
		}
	}()
	if udpLn != nil {
		srv.wg.Add(1)
		go srv.serveUDPLoop(udpLn)
	}

	var runErr error
	select {
	case <-ctx.Done():
	case runErr = <-errCh:
	}

	srv.closeAll()
	if udpLn != nil {
		_ = udpLn.Close()
	}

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
	case "/lp/open":
		s.handleLPOpen(w, r)
	case "/lp/poll":
		s.handleLPPoll(w, r)
	case "/lp/push":
		s.handleLPPush(w, r)
	case "/lp/close":
		s.handleLPClose(w, r)
	case "/lp/probe":
		s.handleLPProbe(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (s *tunnelServer) trackConn(conn io.Closer) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closing {
		return false
	}
	s.activeConns[conn] = struct{}{}
	return true
}

func (s *tunnelServer) untrackConn(conn io.Closer) {
	s.mu.Lock()
	delete(s.activeConns, conn)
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
		if bc, delivered := slot.cancel(); delivered {
			bc.untrack(s)
			bc.close()
		}
	}
}

func (s *tunnelServer) closeAll() {
	s.mu.Lock()
	s.closing = true
	active := make([]io.Closer, 0, len(s.activeConns))
	for conn := range s.activeConns {
		active = append(active, conn)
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
	for id := range s.lpSessions {
		delete(s.lpSessions, id)
	}
	for sid := range s.udpSessions {
		delete(s.udpSessions, sid)
	}
	for key := range s.udpReqCache {
		delete(s.udpReqCache, key)
	}
	for key := range s.udpReqInflight {
		delete(s.udpReqInflight, key)
	}
	s.mu.Unlock()

	for _, slot := range slots {
		if bc, delivered := slot.cancel(); delivered {
			bc.untrack(s)
			bc.close()
		}
	}
	for _, ctrl := range ctrls {
		_ = ctrl.Close()
	}
	for _, conn := range active {
		_ = conn.Close()
	}
}

func (s *tunnelServer) collectServices() []ServiceInfo {
	s.mu.Lock()
	services := make([]ServiceInfo, 0, len(s.registry))
	for name, entry := range s.registry {
		services = append(services, ServiceInfo{
			Name:        name,
			Kind:        normalizeKind(entry.kind),
			SourcePort:  entry.sourcePort,
			ConnectedAt: entry.connectedAt,
		})
	}
	s.mu.Unlock()

	sort.Slice(services, func(i, j int) bool {
		return services[i].Name < services[j].Name
	})
	return services
}

func (s *tunnelServer) registerService(name string, entry *registeredService) (bool, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closing {
		return false, ""
	}
	if _, exists := s.registry[name]; exists {
		return false, "service already exists: " + name
	}
	s.registry[name] = entry
	return true, ""
}

func (s *tunnelServer) unregisterService(name string, entry *registeredService) {
	s.mu.Lock()
	if s.registry[name] == entry {
		delete(s.registry, name)
	}
	s.mu.Unlock()
}

func (s *tunnelServer) lookupService(service string) (*registeredService, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closing {
		return nil, ""
	}
	entry, ok := s.registry[service]
	if !ok || entry == nil {
		return nil, "service offline: " + service
	}
	return entry, ""
}

func parseServiceKind(raw string) (ServiceKind, error) {
	k := normalizeKind(ServiceKind(raw))
	if k != KindTCP && k != KindUDP {
		return "", fmt.Errorf("invalid kind %q (expected tcp or udp)", raw)
	}
	return k, nil
}

func parseOptionalKind(raw string) (ServiceKind, bool, error) {
	if raw == "" {
		return "", false, nil
	}
	k, err := parseServiceKind(raw)
	if err != nil {
		return "", false, err
	}
	return k, true, nil
}

func matchOptionalKind(reqKind ServiceKind, hasKind bool, expected ServiceKind) error {
	if hasKind && reqKind != normalizeKind(expected) {
		return errors.New("service kind mismatch")
	}
	return nil
}

func (s *tunnelServer) openPending(service string, entry *registeredService) (string, *pendingSlot, string) {
	connID, err := generateHexToken(16)
	if err != nil {
		return "", nil, "generate conn id"
	}
	slot := newPendingSlot(entry.kind)
	s.mu.Lock()
	if s.closing {
		s.mu.Unlock()
		return "", nil, "server is shutting down"
	}
	s.pending[connID] = slot
	s.mu.Unlock()

	if err := entry.ctrl.WriteCtrl(CtrlMsg{
		Op:      OpOpen,
		ConnID:  connID,
		Service: service,
	}); err != nil {
		s.failPending(connID)
		return "", nil, "notify expose failed"
	}
	return connID, slot, ""
}

func (s *tunnelServer) popPending(connID string) (*pendingSlot, bool) {
	s.mu.Lock()
	slot, ok := s.pending[connID]
	if ok {
		delete(s.pending, connID)
	}
	s.mu.Unlock()
	return slot, ok
}

func (s *tunnelServer) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(StatusResponse{Services: s.collectServices()})
}

func (s *tunnelServer) handleExpose(w http.ResponseWriter, r *http.Request) {
	s.wg.Add(1)
	defer s.wg.Done()

	name := r.URL.Query().Get("service")
	if err := validateServiceName(name); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	kind, err := parseServiceKind(r.URL.Query().Get("kind"))
	if err != nil {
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
	if !s.trackConn(sws) {
		_ = sws.Close()
		return
	}
	defer func() {
		s.untrackConn(sws)
		_ = sws.Close()
	}()

	entry := &registeredService{
		ctrl:        sws,
		kind:        kind,
		sourcePort:  port,
		connectedAt: time.Now().UTC(),
	}
	if ok, errMsg := s.registerService(name, entry); !ok {
		if errMsg != "" {
			_ = sws.WriteCtrl(CtrlMsg{Op: OpError, Error: errMsg})
		}
		return
	}
	defer s.unregisterService(name, entry)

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
	rawKind := r.URL.Query().Get("kind")

	conn, err := s.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	userWS := NewSafeWS(conn)
	if !s.trackConn(userWS) {
		_ = userWS.Close()
		return
	}
	defer func() {
		s.untrackConn(userWS)
		_ = userWS.Close()
	}()

	if service == "" {
		_ = userWS.WriteCtrl(CtrlMsg{Op: OpError, Error: "missing service parameter"})
		return
	}
	if err := validateServiceName(service); err != nil {
		_ = userWS.WriteCtrl(CtrlMsg{Op: OpError, Error: err.Error()})
		return
	}
	reqKind, hasKind, err := parseOptionalKind(rawKind)
	if err != nil {
		_ = userWS.WriteCtrl(CtrlMsg{Op: OpError, Error: err.Error()})
		return
	}

	entry, errMsg := s.lookupService(service)
	if entry == nil {
		if errMsg != "" {
			_ = userWS.WriteCtrl(CtrlMsg{Op: OpError, Service: service, Error: errMsg})
		}
		return
	}
	kind := normalizeKind(entry.kind)
	if err := matchOptionalKind(reqKind, hasKind, kind); err != nil {
		_ = userWS.WriteCtrl(CtrlMsg{Op: OpError, Service: service, Error: err.Error()})
		return
	}

	if err := userWS.WriteCtrl(CtrlMsg{Op: OpOK, Service: service}); err != nil {
		return
	}

	connID, slot, openErr := s.openPending(service, entry)
	if openErr != "" {
		return
	}
	cleanupPending := func() { s.failPending(connID) }

	timer := time.NewTimer(BridgeWaitTimeout)
	defer timer.Stop()

	var dataConn bridgedConn
	select {
	case c, ok := <-slot.ready:
		if !ok {
			return
		}
		dataConn = c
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
		dataConn.untrack(s)
		dataConn.close()
	}()

	if s.ctx.Err() != nil {
		return
	}

	if kind == KindUDP {
		if dataConn.packet == nil {
			return
		}
		BridgePackets(s.ctx, userWS, dataConn.packet, udpSessionIdleTimeout)
		return
	}
	if dataConn.stream == nil {
		return
	}
	Bridge(s.ctx, userWS, dataConn.stream)
}

func (s *tunnelServer) handleData(w http.ResponseWriter, r *http.Request) {
	s.wg.Add(1)
	defer s.wg.Done()

	connID := r.URL.Query().Get("conn_id")
	rawKind := r.URL.Query().Get("kind")
	conn, err := s.upgrader.Upgrade(w, r, nil)
	if err != nil {
		if connID != "" {
			s.failPending(connID)
		}
		return
	}

	dataWS := NewSafeWS(conn)
	if !s.trackConn(dataWS) {
		_ = dataWS.Close()
		return
	}

	if connID == "" {
		s.untrackConn(dataWS)
		_ = dataWS.Close()
		return
	}
	reqKind, hasKind, err := parseOptionalKind(rawKind)
	if err != nil {
		s.untrackConn(dataWS)
		_ = dataWS.Close()
		return
	}

	slot, ok := s.popPending(connID)
	if !ok {
		s.untrackConn(dataWS)
		_ = dataWS.Close()
		return
	}
	if err := matchOptionalKind(reqKind, hasKind, slot.kind); err != nil {
		s.untrackConn(dataWS)
		_ = dataWS.Close()
		return
	}

	var bc bridgedConn
	if normalizeKind(slot.kind) == KindUDP {
		bc = bridgedConn{packet: dataWS}
	} else {
		bc = bridgedConn{stream: dataWS}
	}
	if !slot.deliver(bc) {
		s.untrackConn(dataWS)
		_ = dataWS.Close()
		return
	}
}

// --- Raw TCP (b1) Serving ---

func (s *tunnelServer) serveRaw(conn net.Conn) {
	defer s.wg.Done()

	if !s.trackConn(conn) {
		_ = conn.Close()
		return
	}

	req, err := readRawHandshake(conn)
	if err != nil {
		s.releaseRawConn(conn)
		return
	}

	if !checkToken(req.Token, s.token) {
		_ = writeRawCtrlLine(conn, CtrlMsg{Op: OpError, Error: "unauthorized"})
		s.releaseRawConn(conn)
		return
	}

	switch req.Op {
	case rawOpProbe:
		_ = writeRawCtrlLine(conn, CtrlMsg{Op: OpOK})
		s.releaseRawConn(conn)
	case rawOpStatus:
		_ = writeRawStatusReply(conn, s.collectServices())
		s.releaseRawConn(conn)
	case rawOpExpose:
		s.serveRawExpose(conn, req)
	case rawOpUse:
		s.serveRawUse(conn, req)
	case rawOpData:
		s.serveRawData(conn, req)
	default:
		_ = writeRawCtrlLine(conn, CtrlMsg{Op: OpError, Error: "unknown op"})
		s.releaseRawConn(conn)
	}
}

func (s *tunnelServer) releaseRawConn(conn net.Conn) {
	s.untrackConn(conn)
	_ = conn.Close()
}

func readRawHandshake(conn net.Conn) (rawRequest, error) {
	_ = conn.SetReadDeadline(time.Now().Add(rawHandshakeTimeout))
	defer func() { _ = conn.SetReadDeadline(time.Time{}) }()

	var line []byte
	one := make([]byte, 1)
	for {
		if _, err := io.ReadFull(conn, one); err != nil {
			return rawRequest{}, err
		}
		if one[0] == '\n' {
			break
		}
		line = append(line, one[0])
		if len(line) > rawMaxRequestBytes {
			return rawRequest{}, errors.New("raw request line too long")
		}
	}

	var req rawRequest
	if err := json.Unmarshal(line, &req); err != nil {
		return rawRequest{}, fmt.Errorf("decode raw request: %w", err)
	}
	return req, nil
}

func writeRawLine(conn net.Conn, data []byte) error {
	_ = conn.SetWriteDeadline(time.Now().Add(WriteTimeout))
	_, err := conn.Write(data)
	_ = conn.SetWriteDeadline(time.Time{})
	return err
}

func writeRawCtrlLine(conn net.Conn, msg CtrlMsg) error {
	raw, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	return writeRawLine(conn, append(raw, '\n'))
}

func writeRawStatusReply(conn net.Conn, services []ServiceInfo) error {
	raw, err := json.Marshal(rawStatusReply{Op: OpOK, Services: services})
	if err != nil {
		return err
	}
	return writeRawLine(conn, append(raw, '\n'))
}

func (s *tunnelServer) serveRawExpose(conn net.Conn, req rawRequest) {
	// tracking moves to rawCtrlConn
	s.untrackConn(conn)

	if err := validateServiceName(req.Service); err != nil {
		_ = writeRawCtrlLine(conn, CtrlMsg{Op: OpError, Error: err.Error()})
		_ = conn.Close()
		return
	}
	kind, err := parseServiceKind(string(req.Kind))
	if err != nil {
		_ = writeRawCtrlLine(conn, CtrlMsg{Op: OpError, Error: err.Error()})
		_ = conn.Close()
		return
	}
	port, err := parsePortInt(req.Port)
	if err != nil {
		_ = writeRawCtrlLine(conn, CtrlMsg{Op: OpError, Error: err.Error()})
		_ = conn.Close()
		return
	}

	if err := writeRawCtrlLine(conn, CtrlMsg{Op: OpOK, Service: req.Service}); err != nil {
		_ = conn.Close()
		return
	}

	rc := newRawCtrlConn(conn)
	if !s.trackConn(rc) {
		_ = rc.Close()
		return
	}
	defer func() {
		s.untrackConn(rc)
		_ = rc.Close()
	}()

	entry := &registeredService{
		ctrl:        rc,
		kind:        kind,
		sourcePort:  port,
		connectedAt: time.Now().UTC(),
	}
	if ok, errMsg := s.registerService(req.Service, entry); !ok {
		if errMsg != "" {
			_ = rc.WriteCtrl(CtrlMsg{Op: OpError, Error: errMsg})
		}
		return
	}
	defer s.unregisterService(req.Service, entry)

	if err := rc.WriteCtrl(CtrlMsg{Op: OpWelcome, Service: req.Service}); err != nil {
		return
	}

	for {
		if _, err := rc.ReadCtrl(); err != nil {
			return
		}
	}
}

func (s *tunnelServer) serveRawUse(conn net.Conn, req rawRequest) {
	defer s.releaseRawConn(conn)

	service := req.Service
	if service == "" {
		_ = writeRawCtrlLine(conn, CtrlMsg{Op: OpError, Error: "missing service parameter"})
		return
	}
	if err := validateServiceName(service); err != nil {
		_ = writeRawCtrlLine(conn, CtrlMsg{Op: OpError, Error: err.Error()})
		return
	}
	reqKind, hasKind, err := parseOptionalKind(string(req.Kind))
	if err != nil {
		_ = writeRawCtrlLine(conn, CtrlMsg{Op: OpError, Error: err.Error()})
		return
	}

	entry, errMsg := s.lookupService(service)
	if entry == nil {
		if errMsg != "" {
			_ = writeRawCtrlLine(conn, CtrlMsg{Op: OpError, Service: service, Error: errMsg})
		}
		return
	}
	kind := normalizeKind(entry.kind)
	if kind == KindUDP {
		_ = writeRawCtrlLine(conn, CtrlMsg{Op: OpError, Service: service, Error: "raw TCP cannot carry UDP service"})
		return
	}
	if err := matchOptionalKind(reqKind, hasKind, kind); err != nil {
		_ = writeRawCtrlLine(conn, CtrlMsg{Op: OpError, Service: service, Error: err.Error()})
		return
	}

	if err := writeRawCtrlLine(conn, CtrlMsg{Op: OpOK, Service: service}); err != nil {
		return
	}

	connID, slot, openErr := s.openPending(service, entry)
	if openErr != "" {
		return
	}
	cleanupPending := func() { s.failPending(connID) }

	timer := time.NewTimer(BridgeWaitTimeout)
	defer timer.Stop()

	var dataConn bridgedConn
	select {
	case c, ok := <-slot.ready:
		if !ok {
			return
		}
		dataConn = c
	case <-timer.C:
		cleanupPending()
		return
	case <-s.ctx.Done():
		cleanupPending()
		return
	}

	defer func() {
		dataConn.untrack(s)
		dataConn.close()
	}()

	if s.ctx.Err() != nil || dataConn.stream == nil {
		return
	}

	Bridge(s.ctx, conn, dataConn.stream)
}

func (s *tunnelServer) serveRawData(conn net.Conn, req rawRequest) {
	connID := req.ConnID
	if connID == "" {
		s.releaseRawConn(conn)
		return
	}
	reqKind, hasKind, err := parseOptionalKind(string(req.Kind))
	if err != nil {
		_ = writeRawCtrlLine(conn, CtrlMsg{Op: OpError, Error: err.Error()})
		s.releaseRawConn(conn)
		return
	}

	slot, ok := s.popPending(connID)
	if !ok {
		s.releaseRawConn(conn)
		return
	}
	if normalizeKind(slot.kind) == KindUDP {
		_ = writeRawCtrlLine(conn, CtrlMsg{Op: OpError, Error: "raw TCP cannot carry UDP service"})
		s.releaseRawConn(conn)
		return
	}
	if err := matchOptionalKind(reqKind, hasKind, slot.kind); err != nil {
		_ = writeRawCtrlLine(conn, CtrlMsg{Op: OpError, Error: err.Error()})
		s.releaseRawConn(conn)
		return
	}

	if err := writeRawCtrlLine(conn, CtrlMsg{Op: OpOK}); err != nil {
		s.releaseRawConn(conn)
		return
	}

	if !slot.deliver(bridgedConn{stream: conn}) {
		s.releaseRawConn(conn)
		return
	}
}

// --- b3: HTTP(S) Long-Poll Serving ---

const (
	lpIdleTimeout = 90 * time.Second
	lpPollWait    = 25 * time.Second
	lpClosedTTL   = 60 * time.Second
)

type lpSession struct {
	id  string
	srv *tunnelServer

	inbound  *lpStream
	outbound *lpStream

	done      chan struct{}
	closeOnce sync.Once

	lastActive atomic.Int64
}

var _ io.ReadWriteCloser = (*lpSession)(nil)

func (sess *lpSession) Read(p []byte) (int, error)  { return sess.inbound.Read(p) }
func (sess *lpSession) Write(b []byte) (int, error) { return sess.outbound.Write(b) }

func (s *tunnelServer) newLPSession() *lpSession {
	id, err := generateHexToken(16)
	if err != nil {
		return nil
	}
	sess := &lpSession{
		id:       id,
		srv:      s,
		inbound:  newLPStream(),
		outbound: newLPStream(),
		done:     make(chan struct{}),
	}
	sess.touch()

	s.mu.Lock()
	if s.closing {
		s.mu.Unlock()
		return nil
	}
	s.lpSessions[id] = sess
	s.mu.Unlock()

	if !s.trackConn(sess) {
		s.mu.Lock()
		delete(s.lpSessions, id)
		s.mu.Unlock()
		return nil
	}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		sess.watchdog()
	}()
	return sess
}

func (sess *lpSession) touch() {
	sess.lastActive.Store(time.Now().UnixNano())
}

func (sess *lpSession) watchdog() {
	for {
		remaining := lpIdleTimeout - time.Since(time.Unix(0, sess.lastActive.Load()))
		if remaining <= 0 {
			sess.Close()
			return
		}
		t := time.NewTimer(remaining)
		select {
		case <-t.C:
		case <-sess.done:
			t.Stop()
			return
		}
	}
}

func (sess *lpSession) Close() error {
	sess.closeOnce.Do(func() {
		close(sess.done)
		_ = sess.inbound.Close()
		_ = sess.outbound.Close()
		sess.srv.untrackConn(sess)
		sess.srv.mu.Lock()
		closing := sess.srv.closing
		sess.srv.mu.Unlock()
		if !closing {
			time.AfterFunc(lpClosedTTL, func() { sess.srv.evictLPSession(sess) })
		}
	})
	return nil
}

func (s *tunnelServer) evictLPSession(sess *lpSession) {
	s.mu.Lock()
	if s.lpSessions[sess.id] == sess {
		delete(s.lpSessions, sess.id)
	}
	s.mu.Unlock()
}

func (s *tunnelServer) lookupLPSession(id string) *lpSession {
	s.mu.Lock()
	sess := s.lpSessions[id]
	s.mu.Unlock()
	return sess
}

type lpCtrlSession struct {
	sess   *lpSession
	lr     lpLineReader
	readMu sync.Mutex
}

var _ CtrlConn = (*lpCtrlSession)(nil)

func newLPCtrlSession(sess *lpSession) *lpCtrlSession {
	c := &lpCtrlSession{sess: sess}
	c.lr = lpLineReader{r: sess.inbound, respond: c.WriteCtrl}
	return c
}

func (c *lpCtrlSession) WriteCtrl(msg CtrlMsg) error {
	raw, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	_, err = c.sess.outbound.Write(append(raw, '\n'))
	return err
}

func (c *lpCtrlSession) ReadCtrl() (CtrlMsg, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	return c.lr.next()
}

func (c *lpCtrlSession) Close() error          { return c.sess.Close() }
func (c *lpCtrlSession) Done() <-chan struct{} { return c.sess.done }

func (s *tunnelServer) handleLPOpen(w http.ResponseWriter, r *http.Request) {
	s.wg.Add(1)
	defer s.wg.Done()

	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	switch r.URL.Query().Get("role") {
	case "expose":
		s.lpOpenExpose(w, r)
	case "use":
		s.lpOpenUse(w, r)
	case "data":
		s.lpOpenData(w, r)
	default:
		writeLPReply(w, lpOpenReply{Op: OpError, Error: "unknown role; expected expose, use or data"})
	}
}

func writeLPReply(w http.ResponseWriter, reply lpOpenReply) {
	raw, err := json.Marshal(reply)
	if err != nil {
		http.Error(w, "encode reply", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(raw)))
	_, _ = w.Write(raw)
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
}

func (s *tunnelServer) lpOpenExpose(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("service")
	if err := validateServiceName(name); err != nil {
		writeLPReply(w, lpOpenReply{Op: OpError, Error: err.Error()})
		return
	}
	kind, err := parseServiceKind(r.URL.Query().Get("kind"))
	if err != nil {
		writeLPReply(w, lpOpenReply{Op: OpError, Error: err.Error()})
		return
	}
	port, err := parsePortInt(r.URL.Query().Get("port"))
	if err != nil {
		writeLPReply(w, lpOpenReply{Op: OpError, Error: err.Error()})
		return
	}

	sess := s.newLPSession()
	if sess == nil {
		writeLPReply(w, lpOpenReply{Op: OpError, Error: "server is shutting down"})
		return
	}
	ctrlSess := newLPCtrlSession(sess)

	writeLPReply(w, lpOpenReply{Op: OpOK, SID: sess.id, Service: name})

	entry := &registeredService{
		ctrl:        ctrlSess,
		kind:        kind,
		sourcePort:  port,
		connectedAt: time.Now().UTC(),
	}
	if ok, errMsg := s.registerService(name, entry); !ok {
		if errMsg != "" {
			_ = ctrlSess.WriteCtrl(CtrlMsg{Op: OpError, Error: errMsg})
		}
		sess.Close()
		return
	}

	// handler must return so the ack completes; the loop serves OpOpen until the session dies
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer func() {
			s.unregisterService(name, entry)
			sess.Close()
		}()

		if err := ctrlSess.WriteCtrl(CtrlMsg{Op: OpWelcome, Service: name}); err != nil {
			return
		}
		for {
			if _, err := ctrlSess.ReadCtrl(); err != nil {
				return
			}
		}
	}()
}

func (s *tunnelServer) lpOpenUse(w http.ResponseWriter, r *http.Request) {
	service := r.URL.Query().Get("service")
	if service == "" {
		writeLPReply(w, lpOpenReply{Op: OpError, Error: "missing service parameter"})
		return
	}
	if err := validateServiceName(service); err != nil {
		writeLPReply(w, lpOpenReply{Op: OpError, Error: err.Error()})
		return
	}
	reqKind, hasKind, err := parseOptionalKind(r.URL.Query().Get("kind"))
	if err != nil {
		writeLPReply(w, lpOpenReply{Op: OpError, Service: service, Error: err.Error()})
		return
	}

	entry, errMsg := s.lookupService(service)
	if entry == nil {
		if errMsg == "" {
			errMsg = "server is shutting down"
		}
		writeLPReply(w, lpOpenReply{Op: OpError, Service: service, Error: errMsg})
		return
	}
	kind := normalizeKind(entry.kind)
	if err := matchOptionalKind(reqKind, hasKind, kind); err != nil {
		writeLPReply(w, lpOpenReply{Op: OpError, Service: service, Error: err.Error()})
		return
	}

	userSess := s.newLPSession()
	if userSess == nil {
		writeLPReply(w, lpOpenReply{Op: OpError, Error: "server is shutting down"})
		return
	}

	connID, slot, openErr := s.openPending(service, entry)
	if openErr != "" {
		userSess.Close()
		writeLPReply(w, lpOpenReply{Op: OpError, Service: service, Error: openErr})
		return
	}
	cleanupPending := func() { s.failPending(connID) }

	timer := time.NewTimer(BridgeWaitTimeout)
	defer timer.Stop()

	var dataConn bridgedConn
	select {
	case c, ok := <-slot.ready:
		if !ok {
			userSess.Close()
			writeLPReply(w, lpOpenReply{Op: OpError, Service: service, Error: "connection setup aborted"})
			return
		}
		dataConn = c
	case <-timer.C:
		cleanupPending()
		userSess.Close()
		writeLPReply(w, lpOpenReply{
			Op:      OpError,
			Service: service,
			Error:   "timed out waiting for expose data connection",
		})
		return
	case <-s.ctx.Done():
		cleanupPending()
		userSess.Close()
		writeLPReply(w, lpOpenReply{Op: OpError, Error: "server is shutting down"})
		return
	case <-userSess.done:
		cleanupPending()
		writeLPReply(w, lpOpenReply{Op: OpError, Service: service, Error: "connection setup aborted"})
		return
	}

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer func() {
			dataConn.untrack(s)
			dataConn.close()
		}()
		if kind == KindUDP {
			if dataConn.packet == nil {
				_ = userSess.Close()
				return
			}
			userPkt := newFramedPacketStream(userSess)
			BridgePackets(s.ctx, userPkt, dataConn.packet, udpSessionIdleTimeout)
			return
		}
		if dataConn.stream == nil {
			_ = userSess.Close()
			return
		}
		Bridge(s.ctx, userSess, dataConn.stream)
	}()

	writeLPReply(w, lpOpenReply{Op: OpOK, SID: userSess.id, Service: service})
}

func (s *tunnelServer) lpOpenData(w http.ResponseWriter, r *http.Request) {
	connID := r.URL.Query().Get("conn_id")
	if connID == "" {
		writeLPReply(w, lpOpenReply{Op: OpError, Error: "missing conn_id parameter"})
		return
	}
	reqKind, hasKind, err := parseOptionalKind(r.URL.Query().Get("kind"))
	if err != nil {
		writeLPReply(w, lpOpenReply{Op: OpError, Error: err.Error()})
		return
	}

	slot, ok := s.popPending(connID)
	if !ok {
		writeLPReply(w, lpOpenReply{Op: OpError, Error: "no pending connection for conn_id"})
		return
	}
	slotKind := normalizeKind(slot.kind)
	if err := matchOptionalKind(reqKind, hasKind, slotKind); err != nil {
		writeLPReply(w, lpOpenReply{Op: OpError, Error: err.Error()})
		return
	}

	sess := s.newLPSession()
	if sess == nil {
		writeLPReply(w, lpOpenReply{Op: OpError, Error: "server is shutting down"})
		return
	}

	var bc bridgedConn
	if slotKind == KindUDP {
		bc = bridgedConn{packet: newFramedPacketStream(sess)}
	} else {
		bc = bridgedConn{stream: sess}
	}
	if !slot.deliver(bc) {
		bc.close()
		writeLPReply(w, lpOpenReply{Op: OpError, Error: "pending connection already delivered"})
		return
	}

	writeLPReply(w, lpOpenReply{Op: OpOK, SID: sess.id})
}

func (s *tunnelServer) handleLPPoll(w http.ResponseWriter, r *http.Request) {
	s.wg.Add(1)
	defer s.wg.Done()

	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	sess := s.lookupLPSession(r.URL.Query().Get("id"))
	if sess == nil {
		http.Error(w, "unknown session", http.StatusNotFound)
		return
	}
	sess.touch()

	chunk := sess.outbound.popUpTo(lpMaxPollBytes)
	if chunk == nil {
		timer := time.NewTimer(lpPollWait)
		defer timer.Stop()
		select {
		case c := <-sess.outbound.chunks:
			if len(c) > lpMaxPollBytes {
				sess.outbound.mu.Lock()
				sess.outbound.pending = append(c[lpMaxPollBytes:], sess.outbound.pending...)
				sess.outbound.mu.Unlock()
				c = c[:lpMaxPollBytes]
			}
			chunk = c
		case <-sess.outbound.done:
			chunk = sess.outbound.popUpTo(lpMaxPollBytes)
			if chunk == nil {
				http.Error(w, "session closed", http.StatusGone)
				return
			}
		case <-timer.C:
			w.WriteHeader(http.StatusNoContent)
			return
		case <-r.Context().Done():
			return
		}
	}

	body := append([]byte(nil), chunk...)
	for len(body) < lpMaxPollBytes {
		c := sess.outbound.popUpTo(lpMaxPollBytes - len(body))
		if c == nil {
			break
		}
		body = append(body, c...)
	}

	w.Header().Set("Content-Type", "application/octet-stream")
	_, _ = w.Write(body)
}

func (s *tunnelServer) handleLPPush(w http.ResponseWriter, r *http.Request) {
	s.wg.Add(1)
	defer s.wg.Done()

	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	sess := s.lookupLPSession(r.URL.Query().Get("id"))
	if sess == nil {
		http.Error(w, "unknown session", http.StatusNotFound)
		return
	}
	sess.touch()

	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, lpMaxPushBytes))
	if err != nil {
		http.Error(w, "push body too large or unreadable", http.StatusRequestEntityTooLarge)
		return
	}

	if _, err := sess.inbound.Write(body); err != nil {
		http.Error(w, "session closed", http.StatusGone)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (s *tunnelServer) handleLPClose(w http.ResponseWriter, r *http.Request) {
	s.wg.Add(1)
	defer s.wg.Done()

	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	sess := s.lookupLPSession(r.URL.Query().Get("id"))
	if sess == nil {
		http.Error(w, "unknown session", http.StatusNotFound)
		return
	}
	sess.Close()
	writeLPReply(w, lpOpenReply{Op: OpOK})
}

func (s *tunnelServer) handleLPProbe(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.WriteHeader(http.StatusNoContent)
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
	rawLn     *chanListener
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
		rawLn:   newChanListener(addr),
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
	if err != nil {
		m.untrackPeeking(conn)
		_ = conn.Close()
		return
	}

	var (
		routedConn net.Conn
		target     *chanListener
	)
	switch {
	case b[0] == rawMagic[0]:
		var rest [len(rawMagic) - 1]byte
		if _, err := io.ReadFull(conn, rest[:]); err != nil || string(rest[:]) != rawMagic[1:] {
			m.untrackPeeking(conn)
			_ = conn.Close()
			return
		}
		routedConn = conn
		target = m.rawLn
	case b[0] == 0x16:
		routedConn = &peekedConn{Conn: conn, first: b[0], hasFirst: true}
		target = m.tlsLn
	case b[0] >= 0x20 && b[0] <= 0x7e:
		routedConn = &peekedConn{Conn: conn, first: b[0], hasFirst: true}
		target = m.httpLn
	default:
		m.untrackPeeking(conn)
		_ = conn.Close()
		return
	}

	m.untrackPeeking(conn)
	_ = conn.SetReadDeadline(time.Time{})

	select {
	case target.ch <- routedConn:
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
		_ = m.rawLn.Close()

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
	m.rawLn.drain()
}

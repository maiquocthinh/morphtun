package main

import (
	"crypto/rand"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// --- Raw UDP (b1) Serving ---

const (
	udpServerInboundDepth = 256
	udpReqCacheTTL        = 30 * time.Second
	udpOpenUseConcurrency = 64
)

type udpReqCacheEntry struct {
	pktType   byte
	reply     udpOpenReply
	sid       [udpSessionIDSize]byte
	hasSID    bool
	expiresAt time.Time
}

type udpServerSession struct {
	sid        [udpSessionIDSize]byte
	srv        *tunnelServer
	conn       net.PacketConn
	inbound    chan []byte
	done       chan struct{}
	writeReady chan struct{}
	closeOnce  sync.Once
	readyOnce  sync.Once

	addrMu   sync.RWMutex
	peerAddr net.Addr

	lastActive atomic.Int64
}

var _ PacketStream = (*udpServerSession)(nil)

func (s *tunnelServer) isClosing() bool {
	s.mu.Lock()
	closing := s.closing
	s.mu.Unlock()
	return closing
}

func (s *tunnelServer) newUDPSession(conn net.PacketConn, addr net.Addr, deferWrites bool) *udpServerSession {
	var sid [udpSessionIDSize]byte
	for attempt := 0; attempt < 8; attempt++ {
		if _, err := rand.Read(sid[:]); err != nil {
			return nil
		}
		s.mu.Lock()
		if s.closing {
			s.mu.Unlock()
			return nil
		}
		if _, exists := s.udpSessions[sid]; !exists {
			var writeReady chan struct{}
			if deferWrites {
				writeReady = make(chan struct{})
			}
			sess := &udpServerSession{
				sid:        sid,
				srv:        s,
				conn:       conn,
				inbound:    make(chan []byte, udpServerInboundDepth),
				done:       make(chan struct{}),
				writeReady: writeReady,
				peerAddr:   addr,
			}
			sess.touch()
			s.udpSessions[sid] = sess
			s.mu.Unlock()

			if !s.trackConn(sess) {
				s.evictUDPSession(sess)
				return nil
			}
			s.wg.Add(1)
			go func() {
				defer s.wg.Done()
				sess.watchdog()
			}()
			return sess
		}
		s.mu.Unlock()
	}
	return nil
}

func (s *tunnelServer) lookupUDPSession(sid [udpSessionIDSize]byte) *udpServerSession {
	s.mu.Lock()
	sess := s.udpSessions[sid]
	s.mu.Unlock()
	return sess
}

func (s *tunnelServer) evictUDPSession(sess *udpServerSession) {
	s.mu.Lock()
	if s.udpSessions[sess.sid] == sess {
		delete(s.udpSessions, sess.sid)
	}
	s.mu.Unlock()
}

func (s *tunnelServer) acquireUDPReq(key string) (cached udpReqCacheEntry, hit bool, inflight bool) {
	if key == "" {
		return udpReqCacheEntry{}, false, false
	}
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if entry, ok := s.udpReqCache[key]; ok {
		if !now.After(entry.expiresAt) {
			return entry, true, false
		}
		delete(s.udpReqCache, key)
	}
	if _, busy := s.udpReqInflight[key]; busy {
		return udpReqCacheEntry{}, false, true
	}
	s.udpReqInflight[key] = struct{}{}
	return udpReqCacheEntry{}, false, false
}

func (s *tunnelServer) releaseUDPReqInflight(key string) {
	if key == "" {
		return
	}
	s.mu.Lock()
	delete(s.udpReqInflight, key)
	s.mu.Unlock()
}

func (s *tunnelServer) storeUDPReq(key string, pktType byte, reply udpOpenReply, sid [udpSessionIDSize]byte, hasSID bool) {
	if key == "" {
		return
	}
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.udpReqInflight, key)
	if s.closing {
		return
	}
	if len(s.udpReqCache) > 256 {
		for k, v := range s.udpReqCache {
			if now.After(v.expiresAt) {
				delete(s.udpReqCache, k)
			}
		}
	}
	s.udpReqCache[key] = udpReqCacheEntry{
		pktType:   pktType,
		reply:     reply,
		sid:       sid,
		hasSID:    hasSID,
		expiresAt: now.Add(udpReqCacheTTL),
	}
}

func (sess *udpServerSession) touch() {
	sess.lastActive.Store(time.Now().UnixNano())
}

func (sess *udpServerSession) setPeerAddr(addr net.Addr) {
	if addr == nil {
		return
	}
	sess.addrMu.Lock()
	sess.peerAddr = addr
	sess.addrMu.Unlock()
}

func (sess *udpServerSession) getPeerAddr() net.Addr {
	sess.addrMu.RLock()
	addr := sess.peerAddr
	sess.addrMu.RUnlock()
	return addr
}

func (sess *udpServerSession) deliverInbound(pkt []byte, addr net.Addr) {
	sess.setPeerAddr(addr)
	sess.touch()
	select {
	case <-sess.done:
		return
	default:
	}
	select {
	case sess.inbound <- pkt:
	default:
	}
}

func (sess *udpServerSession) ReadPacket() ([]byte, error) {
	select {
	case pkt := <-sess.inbound:
		return pkt, nil
	case <-sess.done:
		select {
		case pkt := <-sess.inbound:
			return pkt, nil
		default:
			return nil, io.EOF
		}
	}
}

func (sess *udpServerSession) enableWrites() {
	if sess.writeReady == nil {
		return
	}
	sess.readyOnce.Do(func() {
		close(sess.writeReady)
	})
}

func (sess *udpServerSession) WritePacket(pkt []byte) error {
	if sess.writeReady != nil {
		select {
		case <-sess.writeReady:
		case <-sess.done:
			return net.ErrClosed
		}
	}
	select {
	case <-sess.done:
		return net.ErrClosed
	default:
	}
	frame, err := encodeUDPSessionPacket(udpPktData, sess.sid, pkt)
	if err != nil {
		return err
	}
	_, err = sess.conn.WriteTo(frame, sess.getPeerAddr())
	return err
}

func (sess *udpServerSession) Close() error {
	sess.closeOnce.Do(func() {
		close(sess.done)
		if pkt, err := encodeUDPSessionPacket(udpPktClose, sess.sid, nil); err == nil {
			_, _ = sess.conn.WriteTo(pkt, sess.getPeerAddr())
		}
		sess.srv.untrackConn(sess)
		sess.srv.evictUDPSession(sess)
	})
	return nil
}

func (sess *udpServerSession) watchdog() {
	for {
		remaining := udpSessionIdleTimeout - time.Since(time.Unix(0, sess.lastActive.Load()))
		if remaining <= 0 {
			_ = sess.Close()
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

func sendUDPControlReply(conn net.PacketConn, addr net.Addr, pktType byte, reply udpOpenReply) {
	pkt, err := encodeUDPControlPacket(pktType, reply)
	if err != nil {
		return
	}
	_, _ = conn.WriteTo(pkt, addr)
}

func (s *tunnelServer) serveUDPLoop(udpLn net.PacketConn) {
	defer s.wg.Done()

	openSem := make(chan struct{}, udpOpenUseConcurrency)
	buf := make([]byte, udpDataHeaderSize+maxUDPPacketBytes)
	for {
		n, addr, err := udpLn.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) || s.ctx.Err() != nil || s.isClosing() {
				return
			}
			continue
		}
		pktType, body, ok := decodeUDPPacket(buf[:n])
		if !ok {
			continue
		}
		switch pktType {
		case udpPktProbe:
			req, decErr := decodeUDPControlReq(body)
			if decErr != nil {
				continue
			}
			if !checkToken(req.Token, s.token) {
				sendUDPControlReply(udpLn, addr, udpPktError, udpOpenReply{
					Op:    OpError,
					ReqID: req.ReqID,
					Error: "unauthorized",
				})
				continue
			}
			sendUDPControlReply(udpLn, addr, udpPktProbe, udpOpenReply{
				Op:    OpOK,
				ReqID: req.ReqID,
			})
		case udpPktOpenUse:
			cp := append([]byte(nil), body...)
			select {
			case openSem <- struct{}{}:
				s.wg.Add(1)
				go func(pktBody []byte, peer net.Addr) {
					defer s.wg.Done()
					defer func() { <-openSem }()
					s.handleUDPOpenUse(udpLn, peer, pktBody)
				}(cp, addr)
			default:
			}
		case udpPktOpenData:
			s.handleUDPOpenData(udpLn, addr, body)
		case udpPktData:
			sid, payload, ok := decodeUDPSessionPacket(body)
			if !ok {
				continue
			}
			sess := s.lookupUDPSession(sid)
			if sess == nil {
				continue
			}
			cp := make([]byte, len(payload))
			copy(cp, payload)
			sess.deliverInbound(cp, addr)
		case udpPktKeepalive:
			sid, _, ok := decodeUDPSessionPacket(body)
			if !ok {
				continue
			}
			sess := s.lookupUDPSession(sid)
			if sess == nil {
				continue
			}
			sess.setPeerAddr(addr)
			sess.touch()
			if ka, encErr := encodeUDPSessionPacket(udpPktKeepalive, sid, nil); encErr == nil {
				_, _ = udpLn.WriteTo(ka, addr)
			}
		case udpPktClose:
			sid, _, ok := decodeUDPSessionPacket(body)
			if !ok {
				continue
			}
			if sess := s.lookupUDPSession(sid); sess != nil {
				_ = sess.Close()
			}
		}
	}
}

func (s *tunnelServer) prepareUDPOpen(udpLn net.PacketConn, addr net.Addr, body []byte, cachePrefix string) (req udpOpenReq, reqKey string, ok bool) {
	req, err := decodeUDPControlReq(body)
	if err != nil {
		sendUDPControlReply(udpLn, addr, udpPktError, udpOpenReply{Op: OpError, Error: err.Error()})
		return udpOpenReq{}, "", false
	}
	if !checkToken(req.Token, s.token) {
		sendUDPControlReply(udpLn, addr, udpPktError, udpOpenReply{
			Op:    OpError,
			ReqID: req.ReqID,
			Error: "unauthorized",
		})
		return udpOpenReq{}, "", false
	}
	if req.ReqID != "" {
		reqKey = cachePrefix + req.ReqID
		cached, hit, inflight := s.acquireUDPReq(reqKey)
		if inflight {
			return udpOpenReq{}, "", false
		}
		if hit {
			if cached.hasSID {
				sess := s.lookupUDPSession(cached.sid)
				if sess == nil {
					sendUDPControlReply(udpLn, addr, udpPktError, udpOpenReply{
						Op:      OpError,
						ReqID:   req.ReqID,
						Service: req.Service,
						Error:   "session closed",
					})
					return udpOpenReq{}, "", false
				}
				sess.setPeerAddr(addr)
				sess.touch()
			}
			sendUDPControlReply(udpLn, addr, cached.pktType, cached.reply)
			return udpOpenReq{}, "", false
		}
	}
	return req, reqKey, true
}

func (s *tunnelServer) handleUDPOpenUse(udpLn net.PacketConn, addr net.Addr, body []byte) {
	req, reqKey, ok := s.prepareUDPOpen(udpLn, addr, body, "use:")
	if !ok {
		return
	}
	stored := false
	defer func() {
		if !stored {
			s.releaseUDPReqInflight(reqKey)
		}
	}()

	if req.Service == "" {
		sendUDPControlReply(udpLn, addr, udpPktError, udpOpenReply{
			Op:    OpError,
			ReqID: req.ReqID,
			Error: "missing service parameter",
		})
		return
	}
	if err := validateServiceName(req.Service); err != nil {
		sendUDPControlReply(udpLn, addr, udpPktError, udpOpenReply{
			Op:      OpError,
			ReqID:   req.ReqID,
			Service: req.Service,
			Error:   err.Error(),
		})
		return
	}

	entry, errMsg := s.lookupService(req.Service)
	if entry == nil {
		if errMsg == "" {
			errMsg = "server is shutting down"
		}
		sendUDPControlReply(udpLn, addr, udpPktError, udpOpenReply{
			Op:      OpError,
			ReqID:   req.ReqID,
			Service: req.Service,
			Error:   errMsg,
		})
		return
	}
	if normalizeKind(entry.kind) != KindUDP {
		sendUDPControlReply(udpLn, addr, udpPktError, udpOpenReply{
			Op:      OpError,
			ReqID:   req.ReqID,
			Service: req.Service,
			Error:   "udp transport only supports UDP services",
		})
		return
	}

	sess := s.newUDPSession(udpLn, addr, false)
	if sess == nil {
		sendUDPControlReply(udpLn, addr, udpPktError, udpOpenReply{
			Op:      OpError,
			ReqID:   req.ReqID,
			Service: req.Service,
			Error:   "server is shutting down",
		})
		return
	}

	connID, slot, openErr := s.openPending(req.Service, entry)
	if openErr != "" {
		_ = sess.Close()
		sendUDPControlReply(udpLn, addr, udpPktError, udpOpenReply{
			Op:      OpError,
			ReqID:   req.ReqID,
			Service: req.Service,
			Error:   openErr,
		})
		return
	}

	reply := udpOpenReply{
		Op:        OpOK,
		ReqID:     req.ReqID,
		SessionID: formatUDPSessionID(sess.sid),
		Service:   req.Service,
	}
	if reqKey != "" {
		s.storeUDPReq(reqKey, udpPktOpenUse, reply, sess.sid, true)
		stored = true
	}
	sendUDPControlReply(udpLn, addr, udpPktOpenUse, reply)

	s.wg.Add(1)
	go s.serveUDPUseSession(sess, connID, slot)
}

func (s *tunnelServer) serveUDPUseSession(sess *udpServerSession, connID string, slot *pendingSlot) {
	defer s.wg.Done()
	defer func() { _ = sess.Close() }()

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
	case <-sess.done:
		cleanupPending()
		return
	}

	defer func() {
		dataConn.untrack(s)
		dataConn.close()
	}()

	if s.ctx.Err() != nil || dataConn.packet == nil {
		return
	}

	BridgePackets(s.ctx, sess, dataConn.packet, udpSessionIdleTimeout)
}

func (s *tunnelServer) handleUDPOpenData(udpLn net.PacketConn, addr net.Addr, body []byte) {
	req, reqKey, ok := s.prepareUDPOpen(udpLn, addr, body, "data:")
	if !ok {
		return
	}
	stored := false
	defer func() {
		if !stored {
			s.releaseUDPReqInflight(reqKey)
		}
	}()

	if req.ConnID == "" {
		sendUDPControlReply(udpLn, addr, udpPktError, udpOpenReply{
			Op:    OpError,
			ReqID: req.ReqID,
			Error: "missing conn_id parameter",
		})
		return
	}

	slot, slotOK := s.popPending(req.ConnID)
	if !slotOK {
		sendUDPControlReply(udpLn, addr, udpPktError, udpOpenReply{
			Op:    OpError,
			ReqID: req.ReqID,
			Error: "no pending connection for conn_id",
		})
		return
	}
	if normalizeKind(slot.kind) != KindUDP {
		sendUDPControlReply(udpLn, addr, udpPktError, udpOpenReply{
			Op:    OpError,
			ReqID: req.ReqID,
			Error: "udp transport only supports UDP services",
		})
		return
	}

	sess := s.newUDPSession(udpLn, addr, true)
	if sess == nil {
		sendUDPControlReply(udpLn, addr, udpPktError, udpOpenReply{
			Op:    OpError,
			ReqID: req.ReqID,
			Error: "server is shutting down",
		})
		return
	}

	if !slot.deliver(bridgedConn{packet: sess}) {
		_ = sess.Close()
		sendUDPControlReply(udpLn, addr, udpPktError, udpOpenReply{
			Op:    OpError,
			ReqID: req.ReqID,
			Error: "pending connection already delivered",
		})
		return
	}

	reply := udpOpenReply{
		Op:        OpOK,
		ReqID:     req.ReqID,
		SessionID: formatUDPSessionID(sess.sid),
	}
	if reqKey != "" {
		s.storeUDPReq(reqKey, udpPktOpenData, reply, sess.sid, true)
		stored = true
	}
	sendUDPControlReply(udpLn, addr, udpPktOpenData, reply)
	sess.enableWrites()
}

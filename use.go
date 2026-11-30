package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// --- Use Loop ---

const (
	useMaxOfflineRetries = 3
	useOfflineRetryDelay = 1 * time.Second
	udpUseMaxSessions    = 256
	udpUseSendQueueDepth = 64
)

var ErrAmbiguousPort = errors.New("ambiguous port")

type useTunnel struct {
	cfg               *Config
	transportOverride string
	serviceName       string
	serviceKind       ServiceKind

	adapterMu sync.RWMutex
	adapter   TransportAdapter

	fatalMu  sync.Mutex
	fatalErr error
	cancel   context.CancelFunc
}

func (t *useTunnel) getAdapter() TransportAdapter {
	t.adapterMu.RLock()
	defer t.adapterMu.RUnlock()
	return t.adapter
}

func (t *useTunnel) setAdapter(a TransportAdapter) {
	t.adapterMu.Lock()
	t.adapter = a
	t.adapterMu.Unlock()
}

func (t *useTunnel) setFatal(err error) {
	if err == nil {
		return
	}
	t.fatalMu.Lock()
	if t.fatalErr == nil {
		t.fatalErr = err
	}
	t.fatalMu.Unlock()
	if t.cancel != nil {
		t.cancel()
	}
}

func listenUseError(listenAddr string, listenPort int, err error) error {
	_ = RemoveUseSession(os.Getpid())
	altPort := listenPort + 1
	if altPort > 65535 {
		altPort = listenPort - 1
	}
	return fmt.Errorf("cannot listen on %s (%w); port may already be in use — retry with a different port: morphtun use %d", listenAddr, err, altPort)
}

func RunUse(ctx context.Context, args []string) error {
	transportOverride, targetName, hasName, cliPort, hasPort, err := parseUseArgs(args)
	if err != nil {
		return err
	}

	cfg, err := LoadConfig()
	if err != nil {
		return err
	}
	if strings.TrimSpace(cfg.Server) == "" {
		return fmt.Errorf("%w: server is empty; run `morphtun config --server <domain:port> --token <TOKEN>` first", ErrConfigMissing)
	}
	if strings.TrimSpace(cfg.Token) == "" {
		return fmt.Errorf("%w: run `morphtun config --server %s --token <TOKEN>`", ErrTokenMissing, cfg.Server)
	}

	ctrlOverride := transportOverride
	if strings.EqualFold(strings.TrimSpace(transportOverride), "udp") {
		ctrlOverride = ""
	}
	ctrlAdapter, err := ResolveTransport(ctx, cfg, KindTCP, ctrlOverride)
	if err != nil {
		return err
	}

	services, err := ctrlAdapter.FetchStatus(ctx, cfg.Server, cfg.Token)
	if err != nil && IsTransportError(err) && ctrlOverride == "" && ctx.Err() == nil {
		newAdapter, rerr := ReResolveTransport(ctx, cfg, KindTCP, ctrlAdapter.ID(), ctrlOverride)
		if rerr == nil {
			ctrlAdapter = newAdapter
			services, err = ctrlAdapter.FetchStatus(ctx, cfg.Server, cfg.Token)
		} else if errors.Is(rerr, ErrUnauthorized) {
			return rerr
		}
	}
	if err != nil {
		return err
	}

	chosen, err := selectUseService(ctx, cfg, services, targetName, hasName, cliPort, hasPort)
	if err != nil {
		return err
	}

	serviceKind := normalizeKind(chosen.Kind)
	adapter, err := ResolveTransport(ctx, cfg, serviceKind, transportOverride)
	if err != nil {
		return err
	}

	listenPort := chosen.SourcePort
	if hasPort {
		listenPort = cliPort
	}
	if listenPort < 1 || listenPort > 65535 {
		return fmt.Errorf("invalid listen port %d for service %q; specify a port: morphtun use <port>", listenPort, chosen.Name)
	}

	listenAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(listenPort))
	sess := UseSession{
		Service: chosen.Name,
		Kind:    serviceKind,
		Listen:  listenAddr,
		Server:  cfg.Server,
		PID:     os.Getpid(),
	}
	if _, err := WriteUseSession(sess); err != nil {
		return err
	}

	useCtx, useCancel := context.WithCancel(ctx)
	defer useCancel()

	tun := &useTunnel{
		cfg:               cfg,
		transportOverride: transportOverride,
		serviceName:       chosen.Name,
		serviceKind:       serviceKind,
		adapter:           adapter,
		cancel:            useCancel,
	}

	if serviceKind == KindUDP {
		pc, err := net.ListenPacket("udp", listenAddr)
		if err != nil {
			return listenUseError(listenAddr, listenPort, err)
		}
		defer func() { _ = RemoveUseSession(os.Getpid()) }()

		go func() {
			<-useCtx.Done()
			_ = pc.Close()
		}()

		fmt.Printf("Using UDP service %q on %s (server: %s, transport: %s)\n", chosen.Name, listenAddr, cfg.Server, adapter.ID())
		fmt.Println("Press Ctrl+C to stop.")
		tun.runUDPLoop(useCtx, pc)
	} else {
		ln, err := net.Listen("tcp", listenAddr)
		if err != nil {
			return listenUseError(listenAddr, listenPort, err)
		}
		defer func() { _ = RemoveUseSession(os.Getpid()) }()

		go func() {
			<-useCtx.Done()
			_ = ln.Close()
		}()

		fmt.Printf("Using service %q on %s (server: %s, transport: %s)\n", chosen.Name, listenAddr, cfg.Server, adapter.ID())
		fmt.Println("Press Ctrl+C to stop.")
		tun.runTCPLoop(useCtx, listenAddr, ln)
	}

	if ctx.Err() != nil {
		return nil
	}

	tun.fatalMu.Lock()
	retErr := tun.fatalErr
	tun.fatalMu.Unlock()
	return retErr
}

func (t *useTunnel) runTCPLoop(useCtx context.Context, listenAddr string, ln net.Listener) {
	var connWg sync.WaitGroup
	for {
		tcpConn, err := ln.Accept()
		if err != nil {
			if useCtx.Err() != nil {
				break
			}
			t.setFatal(fmt.Errorf("accept on %s: %w", listenAddr, err))
			break
		}

		connWg.Add(1)
		go func(c net.Conn) {
			defer connWg.Done()
			t.handleTCPConn(useCtx, c)
		}(tcpConn)
	}
	connWg.Wait()
}

// --- Args & Service Selection ---

func parseUseArgs(args []string) (transportOverride, targetName string, hasName bool, port int, hasPort bool, err error) {
	var pos []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		if strings.HasPrefix(arg, "--") {
			nameVal := arg[2:]
			if eq := strings.IndexByte(nameVal, '='); eq >= 0 {
				name := nameVal[:eq]
				val := nameVal[eq+1:]
				if name != "transport" {
					return "", "", false, 0, false, fmt.Errorf("unknown flag: --%s", name)
				}
				if strings.TrimSpace(val) == "" {
					return "", "", false, 0, false, errors.New("flag --transport requires a value")
				}
				transportOverride = val
				continue
			}
			if nameVal != "transport" {
				return "", "", false, 0, false, fmt.Errorf("unknown flag: --%s", nameVal)
			}
			if i+1 >= len(args) {
				return "", "", false, 0, false, errors.New("flag --transport requires a value")
			}
			i++
			if strings.TrimSpace(args[i]) == "" {
				return "", "", false, 0, false, errors.New("flag --transport requires a value")
			}
			transportOverride = args[i]
			continue
		}
		if strings.HasPrefix(arg, "-") && len(arg) > 1 {
			return "", "", false, 0, false, fmt.Errorf("unknown flag: %s", arg)
		}
		pos = append(pos, arg)
	}

	switch len(pos) {
	case 0:
		return transportOverride, "", false, 0, false, nil
	case 1:
		if isAllDigits(pos[0]) {
			p, err := parsePortInt(pos[0])
			if err != nil {
				return "", "", false, 0, false, fmt.Errorf("invalid port %q: %w", pos[0], err)
			}
			return transportOverride, "", false, p, true, nil
		}
		if err := validateServiceName(pos[0]); err != nil {
			return "", "", false, 0, false, err
		}
		return transportOverride, pos[0], true, 0, false, nil
	case 2:
		if err := validateServiceName(pos[0]); err != nil {
			return "", "", false, 0, false, err
		}
		p, err := parsePortInt(pos[1])
		if err != nil {
			return "", "", false, 0, false, fmt.Errorf("invalid port %q: %w", pos[1], err)
		}
		return transportOverride, pos[0], true, p, true, nil
	default:
		return "", "", false, 0, false, errors.New("usage: morphtun use [--transport <mode>] [name] [port]")
	}
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func selectUseService(ctx context.Context, cfg *Config, services []ServiceInfo, targetName string, hasName bool, cliPort int, hasPort bool) (ServiceInfo, error) {
	if len(services) == 0 {
		return ServiceInfo{}, fmt.Errorf("%w: no services online on %s", ErrServiceOffline, cfg.Server)
	}

	sorted := make([]ServiceInfo, len(services))
	copy(sorted, services)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].Name < sorted[j].Name
	})

	names := make([]string, len(sorted))
	for i, svc := range sorted {
		names[i] = svc.Name
	}

	if hasName {
		for _, svc := range sorted {
			if svc.Name == targetName {
				if cfg.LastUseService != svc.Name {
					if err := UpdateLastUseService(cfg, svc.Name); err != nil {
						return ServiceInfo{}, err
					}
				}
				return svc, nil
			}
		}
		return ServiceInfo{}, fmt.Errorf("%w: service %q is not online on %s (online: %s)", ErrServiceOffline, targetName, cfg.Server, strings.Join(names, ", "))
	}

	if hasPort {
		var portMatches []ServiceInfo
		for _, svc := range sorted {
			if svc.SourcePort == cliPort {
				portMatches = append(portMatches, svc)
			}
		}
		if len(portMatches) >= 2 {
			matchNames := make([]string, len(portMatches))
			for i, svc := range portMatches {
				matchNames[i] = svc.Name
			}
			return ServiceInfo{}, fmt.Errorf("%w: %d services share source port %d (%s); specify which service to use: morphtun use <name> %d", ErrAmbiguousPort, len(portMatches), cliPort, strings.Join(matchNames, ", "), cliPort)
		}
		if len(portMatches) == 1 {
			chosen := portMatches[0]
			if cfg.LastUseService != chosen.Name {
				if err := UpdateLastUseService(cfg, chosen.Name); err != nil {
					return ServiceInfo{}, err
				}
			}
			return chosen, nil
		}
	}

	if len(sorted) == 1 {
		return sorted[0], nil
	}

	if cfg.LastUseService != "" {
		for _, svc := range sorted {
			if svc.Name == cfg.LastUseService {
				return svc, nil
			}
		}
	}

	if !IsTTY() {
		return ServiceInfo{}, fmt.Errorf("%w: multiple services online (%s); specify one (`morphtun use <name>`) or run interactively once to select", ErrNonTTYInput, strings.Join(names, ", "))
	}

	chosen, err := promptServiceMenu(ctx, sorted)
	if err != nil {
		return ServiceInfo{}, err
	}
	if err := UpdateLastUseService(cfg, chosen.Name); err != nil {
		return ServiceInfo{}, err
	}
	return chosen, nil
}

func promptServiceMenu(ctx context.Context, services []ServiceInfo) (ServiceInfo, error) {
	fmt.Fprintln(os.Stderr, "Online services:")
	for i, svc := range services {
		fmt.Fprintf(os.Stderr, "  %d) %s (%s, source port %d)\n", i+1, svc.Name, normalizeKind(svc.Kind), svc.SourcePort)
	}

	prompt := fmt.Sprintf("Select service [1-%d]: ", len(services))
	for {
		if ctx.Err() != nil {
			return ServiceInfo{}, ctx.Err()
		}
		line, err := PromptLine(prompt)
		if ctx.Err() != nil {
			return ServiceInfo{}, ctx.Err()
		}
		if err != nil {
			return ServiceInfo{}, fmt.Errorf("read service selection: %w", err)
		}
		idx, convErr := strconv.Atoi(line)
		if convErr != nil || idx < 1 || idx > len(services) {
			fmt.Fprintf(os.Stderr, "Invalid choice %q. Enter a number from 1 to %d.\n", line, len(services))
			continue
		}
		return services[idx-1], nil
	}
}

// --- Data Stream & Retry ---

func (t *useTunnel) handleTCPConn(ctx context.Context, tcpConn net.Conn) {
	stream, fatal, err := dialUseWithRetry(ctx, t, func(a TransportAdapter) (io.ReadWriteCloser, error) {
		return dialUseStream(ctx, a, t.cfg.Server, t.serviceName, t.cfg.Token)
	})
	if err != nil {
		_ = tcpConn.Close()
		if ctx.Err() != nil {
			return
		}
		if fatal {
			t.setFatal(err)
		} else {
			fmt.Fprintf(os.Stderr, "Connection to %q failed: %v\n", t.serviceName, err)
		}
		return
	}

	Bridge(ctx, tcpConn, stream)
}

func dialUseWithRetry[T any](ctx context.Context, t *useTunnel, dial func(TransportAdapter) (T, error)) (res T, fatal bool, err error) {
	offlineRetries := 0
	transportResolved := false

	for {
		if ctx.Err() != nil {
			return res, false, ctx.Err()
		}

		curAdapter := t.getAdapter()
		res, err = dial(curAdapter)
		if err == nil {
			return res, false, nil
		}
		if ctx.Err() != nil {
			return res, false, ctx.Err()
		}
		if errors.Is(err, ErrUnauthorized) {
			return res, true, err
		}
		if errors.Is(err, ErrServiceOffline) {
			if offlineRetries >= useMaxOfflineRetries {
				return res, true, fmt.Errorf("%w: service %q is no longer available after %d retries", ErrServiceOffline, t.serviceName, useMaxOfflineRetries)
			}
			offlineRetries++
			fmt.Fprintf(os.Stderr, "Service %q offline, retrying (%d/%d)...\n", t.serviceName, offlineRetries, useMaxOfflineRetries)
			if sleepErr := sleepContext(ctx, useOfflineRetryDelay); sleepErr != nil {
				return res, false, sleepErr
			}
			continue
		}
		if IsTransportError(err) && t.transportOverride == "" && !transportResolved {
			transportResolved = true
			newAdapter, rerr := ReResolveTransport(ctx, t.cfg, t.serviceKind, curAdapter.ID(), t.transportOverride)
			if rerr == nil {
				t.setAdapter(newAdapter)
				continue
			}
			if errors.Is(rerr, ErrUnauthorized) {
				return res, true, rerr
			}
			return res, false, rerr
		}
		return res, false, err
	}
}

func sleepContext(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// --- UDP Use Loop ---

type udpUseSession struct {
	key        string
	clientAddr net.Addr
	sendCh     chan []byte
	done       chan struct{}
	closeOnce  sync.Once
	lastActive atomic.Int64
}

func (s *udpUseSession) touch() {
	s.lastActive.Store(time.Now().UnixNano())
}

func (s *udpUseSession) close() {
	s.closeOnce.Do(func() {
		close(s.done)
	})
}

func (t *useTunnel) runUDPLoop(useCtx context.Context, pc net.PacketConn) {
	var (
		mu       sync.Mutex
		sessions = make(map[string]*udpUseSession)
		sessWg   sync.WaitGroup
	)

	removeSession := func(s *udpUseSession) {
		mu.Lock()
		if sessions[s.key] == s {
			delete(sessions, s.key)
		}
		mu.Unlock()
	}

	closeAllSessions := func() {
		mu.Lock()
		list := make([]*udpUseSession, 0, len(sessions))
		for k, s := range sessions {
			list = append(list, s)
			delete(sessions, k)
		}
		mu.Unlock()
		for _, s := range list {
			s.close()
		}
	}

	buf := make([]byte, maxUDPPacketBytes+1)
	for {
		n, clientAddr, err := pc.ReadFrom(buf)
		if err != nil {
			if useCtx.Err() != nil || errors.Is(err, net.ErrClosed) {
				break
			}
			t.setFatal(fmt.Errorf("read udp on %s: %w", pc.LocalAddr(), err))
			break
		}
		if n > maxUDPPacketBytes {
			continue
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])

		key := clientAddr.String()
		mu.Lock()
		s, exists := sessions[key]
		if exists {
			s.touch()
			select {
			case s.sendCh <- pkt:
			default:
			}
			mu.Unlock()
			continue
		}
		if len(sessions) >= udpUseMaxSessions {
			mu.Unlock()
			continue
		}
		s = &udpUseSession{
			key:        key,
			clientAddr: clientAddr,
			sendCh:     make(chan []byte, udpUseSendQueueDepth),
			done:       make(chan struct{}),
		}
		s.touch()
		s.sendCh <- pkt
		sessions[key] = s
		sessWg.Add(1)
		mu.Unlock()

		go func(sess *udpUseSession) {
			defer sessWg.Done()
			t.runUDPSession(useCtx, pc, sess, removeSession)
		}(s)
	}

	closeAllSessions()
	sessWg.Wait()
}

func (t *useTunnel) runUDPSession(
	ctx context.Context,
	pc net.PacketConn,
	s *udpUseSession,
	removeSession func(*udpUseSession),
) {
	sessCtx, sessCancel := context.WithCancel(ctx)
	stopWatch := make(chan struct{})
	var watchWg sync.WaitGroup
	watchWg.Add(1)
	go func() {
		defer watchWg.Done()
		select {
		case <-s.done:
			sessCancel()
		case <-stopWatch:
		}
	}()

	pktStream, fatal, err := dialUseWithRetry(sessCtx, t, func(a TransportAdapter) (PacketStream, error) {
		return dialUsePackets(sessCtx, a, t.cfg.Server, t.serviceName, t.cfg.Token)
	})
	if err != nil {
		removeSession(s)
		s.close()
		close(stopWatch)
		watchWg.Wait()
		sessCancel()
		if ctx.Err() != nil {
			return
		}
		if fatal {
			t.setFatal(err)
		} else {
			fmt.Fprintf(os.Stderr, "UDP connection to %q failed: %v\n", t.serviceName, err)
		}
		return
	}

	var closeOnce sync.Once
	shutdown := func() {
		closeOnce.Do(func() {
			removeSession(s)
			s.close()
			sessCancel()
			_ = pktStream.Close()
		})
	}
	defer func() {
		shutdown()
		close(stopWatch)
		watchWg.Wait()
	}()

	var ioWg sync.WaitGroup
	ioWg.Add(3)

	go func() {
		defer ioWg.Done()
		for {
			pkt, err := pktStream.ReadPacket()
			if err != nil {
				shutdown()
				return
			}
			s.touch()
			if _, err := pc.WriteTo(pkt, s.clientAddr); err != nil {
				shutdown()
				return
			}
			s.touch()
		}
	}()

	go func() {
		defer ioWg.Done()
		for {
			select {
			case <-s.done:
				shutdown()
				return
			case <-sessCtx.Done():
				shutdown()
				return
			case pkt := <-s.sendCh:
				s.touch()
				if err := pktStream.WritePacket(pkt); err != nil {
					shutdown()
					return
				}
				s.touch()
			}
		}
	}()

	go func() {
		defer ioWg.Done()
		for {
			remaining := udpSessionIdleTimeout - time.Since(time.Unix(0, s.lastActive.Load()))
			if remaining <= 0 {
				shutdown()
				return
			}
			timer := time.NewTimer(remaining)
			select {
			case <-timer.C:
			case <-s.done:
				timer.Stop()
				shutdown()
				return
			case <-sessCtx.Done():
				timer.Stop()
				shutdown()
				return
			}
		}
	}()

	ioWg.Wait()
}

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
	"time"
)

// --- Use Loop ---

const (
	useMaxOfflineRetries = 3
	useOfflineRetryDelay = 1 * time.Second
)

var ErrAmbiguousPort = errors.New("ambiguous port")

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

	adapter, err := ResolveTransport(ctx, cfg, KindTCP, transportOverride)
	if err != nil {
		return err
	}

	services, err := adapter.FetchStatus(ctx, cfg.Server, cfg.Token)
	if err != nil && IsTransportError(err) && transportOverride == "" && ctx.Err() == nil {
		newAdapter, rerr := ReResolveTransport(ctx, cfg, KindTCP, adapter.ID(), transportOverride)
		if rerr == nil {
			adapter = newAdapter
			services, err = adapter.FetchStatus(ctx, cfg.Server, cfg.Token)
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
		Listen:  listenAddr,
		Server:  cfg.Server,
		PID:     os.Getpid(),
	}
	if _, err := WriteUseSession(sess); err != nil {
		return err
	}

	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		_ = RemoveUseSession(os.Getpid())
		altPort := listenPort + 1
		if altPort > 65535 {
			altPort = listenPort - 1
		}
		return fmt.Errorf("cannot listen on %s (%w); port may already be in use — retry with a different port: morphtun use %d", listenAddr, err, altPort)
	}
	defer func() {
		_ = RemoveUseSession(os.Getpid())
	}()

	useCtx, useCancel := context.WithCancel(ctx)
	defer useCancel()

	go func() {
		<-useCtx.Done()
		_ = ln.Close()
	}()

	fmt.Printf("Using service %q on %s (server: %s, transport: %s)\n", chosen.Name, listenAddr, cfg.Server, adapter.ID())
	fmt.Println("Press Ctrl+C to stop.")

	var (
		adapterMu sync.RWMutex
		connWg    sync.WaitGroup
		fatalMu   sync.Mutex
		fatalErr  error
	)

	setFatal := func(err error) {
		if err == nil {
			return
		}
		fatalMu.Lock()
		if fatalErr == nil {
			fatalErr = err
		}
		fatalMu.Unlock()
		useCancel()
	}

	getAdapter := func() TransportAdapter {
		adapterMu.RLock()
		defer adapterMu.RUnlock()
		return adapter
	}

	setAdapter := func(a TransportAdapter) {
		adapterMu.Lock()
		adapter = a
		adapterMu.Unlock()
	}

	for {
		tcpConn, err := ln.Accept()
		if err != nil {
			if useCtx.Err() != nil {
				break
			}
			setFatal(fmt.Errorf("accept on %s: %w", listenAddr, err))
			break
		}

		connWg.Add(1)
		go func(c net.Conn) {
			defer connWg.Done()
			handleUseConn(useCtx, cfg, getAdapter, setAdapter, transportOverride, chosen.Name, c, setFatal)
		}(tcpConn)
	}

	connWg.Wait()

	if ctx.Err() != nil {
		return nil
	}

	fatalMu.Lock()
	retErr := fatalErr
	fatalMu.Unlock()
	return retErr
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
		fmt.Fprintf(os.Stderr, "  %d) %s (source port %d)\n", i+1, svc.Name, svc.SourcePort)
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

func handleUseConn(
	ctx context.Context,
	cfg *Config,
	getAdapter func() TransportAdapter,
	setAdapter func(TransportAdapter),
	transportOverride string,
	serviceName string,
	tcpConn net.Conn,
	setFatal func(error),
) {
	stream, fatal, err := dialUseStreamWithRetry(ctx, cfg, getAdapter, setAdapter, transportOverride, serviceName)
	if err != nil {
		_ = tcpConn.Close()
		if ctx.Err() != nil {
			return
		}
		if fatal {
			setFatal(err)
		} else {
			fmt.Fprintf(os.Stderr, "Connection to %q failed: %v\n", serviceName, err)
		}
		return
	}

	Bridge(ctx, tcpConn, stream)
}

func dialUseStreamWithRetry(
	ctx context.Context,
	cfg *Config,
	getAdapter func() TransportAdapter,
	setAdapter func(TransportAdapter),
	transportOverride string,
	serviceName string,
) (stream io.ReadWriteCloser, fatal bool, err error) {
	offlineRetries := 0
	transportResolved := false

	for {
		if ctx.Err() != nil {
			return nil, false, ctx.Err()
		}

		curAdapter := getAdapter()
		stream, err = curAdapter.DialUseStream(ctx, cfg.Server, serviceName, cfg.Token)
		if err == nil {
			return stream, false, nil
		}
		if ctx.Err() != nil {
			return nil, false, ctx.Err()
		}
		if errors.Is(err, ErrUnauthorized) {
			return nil, true, err
		}
		if errors.Is(err, ErrServiceOffline) {
			if offlineRetries >= useMaxOfflineRetries {
				return nil, true, fmt.Errorf("%w: service %q is no longer available after %d retries", ErrServiceOffline, serviceName, useMaxOfflineRetries)
			}
			offlineRetries++
			fmt.Fprintf(os.Stderr, "Service %q offline, retrying (%d/%d)...\n", serviceName, offlineRetries, useMaxOfflineRetries)
			if sleepErr := sleepContext(ctx, useOfflineRetryDelay); sleepErr != nil {
				return nil, false, sleepErr
			}
			continue
		}
		if IsTransportError(err) && transportOverride == "" && !transportResolved {
			transportResolved = true
			newAdapter, rerr := ReResolveTransport(ctx, cfg, KindTCP, curAdapter.ID(), transportOverride)
			if rerr == nil {
				setAdapter(newAdapter)
				continue
			}
			if errors.Is(rerr, ErrUnauthorized) {
				return nil, true, rerr
			}
			return nil, false, rerr
		}
		return nil, false, err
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

package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
)

var detectMu sync.Mutex

// --- Resolve & Fallback ---

func ResolveTransport(ctx context.Context, cfg *Config, kind ServiceKind, override string) (TransportAdapter, error) {
	if cfg == nil {
		return nil, ErrConfigMissing
	}

	if strings.TrimSpace(override) != "" {
		candidates, err := adaptersForOverride(kind, override)
		if err != nil {
			return nil, err
		}
		return probeCandidates(ctx, cfg.Server, cfg.Token, kind, candidates)
	}

	detectMu.Lock()
	defer detectMu.Unlock()

	if cachedID := GetCachedTransport(cfg, kind); cachedID != "" {
		if a, ok := findAdapterByID(kind, cachedID); ok && a.Implemented() {
			return a, nil
		}
	}

	return probeAndCacheLocked(ctx, cfg, kind)
}

func ReResolveTransport(ctx context.Context, cfg *Config, kind ServiceKind, failedID, override string) (TransportAdapter, error) {
	if cfg == nil {
		return nil, ErrConfigMissing
	}

	if strings.TrimSpace(override) != "" {
		candidates, err := adaptersForOverride(kind, override)
		if err != nil {
			return nil, err
		}
		return probeCandidates(ctx, cfg.Server, cfg.Token, kind, candidates)
	}

	detectMu.Lock()
	defer detectMu.Unlock()

	if currentID := GetCachedTransport(cfg, kind); currentID != "" && currentID != failedID {
		if a, ok := findAdapterByID(kind, currentID); ok && a.Implemented() {
			return a, nil
		}
	}

	a, err := probeCandidates(ctx, cfg.Server, cfg.Token, kind, adaptersForKind(kind))
	if err != nil {
		if errors.Is(err, ErrUnauthorized) {
			return nil, err
		}
		_, _ = ClearCachedTransportIfMatch(cfg, kind, failedID)
		return nil, err
	}
	if err := SetCachedTransport(cfg, kind, a.ID()); err != nil {
		return nil, err
	}
	return a, nil
}

func probeAndCacheLocked(ctx context.Context, cfg *Config, kind ServiceKind) (TransportAdapter, error) {
	candidates := adaptersForKind(kind)
	a, err := probeCandidates(ctx, cfg.Server, cfg.Token, kind, candidates)
	if err != nil {
		return nil, err
	}
	if err := SetCachedTransport(cfg, kind, a.ID()); err != nil {
		return nil, err
	}
	return a, nil
}

func probeCandidates(ctx context.Context, server, token string, kind ServiceKind, candidates []TransportAdapter) (TransportAdapter, error) {
	var lastErr error
	var sawImplemented bool

	for _, a := range candidates {
		if !a.Supports(kind) {
			continue
		}
		if !a.Implemented() {
			continue
		}
		sawImplemented = true
		err := a.Detect(ctx, server, token)
		if err == nil {
			return a, nil
		}
		if errors.Is(err, ErrUnauthorized) || errors.Is(err, context.Canceled) {
			return nil, err
		}
		lastErr = err
	}

	if !sawImplemented {
		return nil, ErrNotImplemented
	}
	if lastErr == nil {
		lastErr = errors.New("no matching transport adapter")
	}
	return nil, fmt.Errorf("no working transport for %s (%s): %w", kind, server, lastErr)
}

// --- Adapter Lookup ---

func adaptersForKind(kind ServiceKind) []TransportAdapter {
	var out []TransportAdapter
	for _, a := range allAdapters() {
		if a.Supports(kind) {
			out = append(out, a)
		}
	}
	return out
}

func findAdapterByID(kind ServiceKind, id string) (TransportAdapter, bool) {
	for _, a := range allAdapters() {
		if a.ID() == id && a.Supports(kind) {
			return a, true
		}
	}
	return nil, false
}

func adaptersForOverride(kind ServiceKind, override string) ([]TransportAdapter, error) {
	norm := strings.ToLower(strings.TrimSpace(override))
	switch norm {
	case "tcp":
		if kind != KindTCP {
			return nil, fmt.Errorf("transport %q does not support %s service", override, kind)
		}
		return []TransportAdapter{rawTCPAdapter{}}, nil
	case "udp":
		if kind != KindUDP {
			return nil, fmt.Errorf("transport %q does not support %s service", override, kind)
		}
		return []TransportAdapter{rawUDPAdapter{}}, nil
	case "ws(s)":
		return []TransportAdapter{wsAdapter{useTLS: true}, wsAdapter{useTLS: false}}, nil
	case "wss":
		return []TransportAdapter{wsAdapter{useTLS: true}}, nil
	case "ws":
		return []TransportAdapter{wsAdapter{useTLS: false}}, nil
	case "http(s)":
		return []TransportAdapter{httpLongPollAdapter{useTLS: true}, httpLongPollAdapter{useTLS: false}}, nil
	case "https":
		return []TransportAdapter{httpLongPollAdapter{useTLS: true}}, nil
	case "http":
		return []TransportAdapter{httpLongPollAdapter{useTLS: false}}, nil
	default:
		return nil, fmt.Errorf("unknown transport %q (expected tcp, udp, ws(s), wss, ws, http(s), https, http)", override)
	}
}

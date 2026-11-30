package main

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestDetectSkipsUnimplementedAndPrefersWSS(t *testing.T) {
	setupTempHome(t)
	const token = "detect-token-1"
	rs := startTestServer(t, token)

	// Verify matrix filtering: rawUDP is not implemented; rawTCP and httpLP are.
	tcpAdapters := adaptersForKind(KindTCP)
	if len(tcpAdapters) != 5 {
		t.Fatalf("expected 5 adapters for KindTCP (excluding rawUDP), got %d", len(tcpAdapters))
	}
	for _, a := range tcpAdapters {
		if a.ID() == "udp" {
			t.Fatal("KindTCP must not include rawUDPAdapter")
		}
	}
	// b1(tcp), b2(wss,ws), b3(https,http) all Implemented() == true for KindTCP.
	for _, a := range tcpAdapters {
		if !a.Implemented() {
			t.Fatalf("adapter %s (%s) should be Implemented() for KindTCP", a.ID(), a.Tier())
		}
	}

	udpAdapters := adaptersForKind(KindUDP)
	if len(udpAdapters) != 5 {
		t.Fatalf("expected 5 adapters for KindUDP (excluding rawTCP), got %d", len(udpAdapters))
	}
	for _, a := range udpAdapters {
		if a.ID() == "tcp" {
			t.Fatal("KindUDP must not include rawTCPAdapter")
		}
	}

	cfg, err := ConfigureServer(rs.addr, token, true, true)
	if err != nil {
		t.Fatalf("ConfigureServer: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	adapter, err := ResolveTransport(ctx, cfg, KindTCP, "")
	if err != nil {
		t.Fatalf("ResolveTransport KindTCP: %v", err)
	}
	if adapter.ID() != "tcp" || adapter.Tier() != "b1" {
		t.Fatalf("got adapter %s (%s), want tcp (b1)", adapter.ID(), adapter.Tier())
	}

	// Verify cache was persisted on disk.
	reloaded, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if got := GetCachedTransport(reloaded, KindTCP); got != "tcp" {
		t.Fatalf("persisted tcp cache = %q, want tcp", got)
	}

	// KindUDP skips b1 (udp unimplemented) and picks ws(s):tls.
	udpAdapter, err := ResolveTransport(ctx, reloaded, KindUDP, "")
	if err != nil {
		t.Fatalf("ResolveTransport KindUDP: %v", err)
	}
	if udpAdapter.ID() != "ws(s):tls" {
		t.Fatalf("got udp adapter %s, want ws(s):tls", udpAdapter.ID())
	}
	reloaded, err = LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig 2: %v", err)
	}
	if GetCachedTransport(reloaded, KindTCP) != "tcp" || GetCachedTransport(reloaded, KindUDP) != "ws(s):tls" {
		t.Fatalf("unexpected transport cache map: %+v", reloaded.Transport)
	}
}

func TestDetectFallsBackToWSWhenTLSBlocked(t *testing.T) {
	setupTempHome(t)
	const token = "fallback-token"
	rs := startTestServer(t, token)
	proxyAddr := startTLSBlockingProxy(t, rs.addr)
	rawBlockedAddr := startMagicBlockingProxy(t, proxyAddr)

	cfg, err := ConfigureServer(rawBlockedAddr, token, true, true)
	if err != nil {
		t.Fatalf("ConfigureServer: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	adapter, err := ResolveTransport(ctx, cfg, KindTCP, "")
	if err != nil {
		t.Fatalf("ResolveTransport with TLS blocked: %v", err)
	}
	if adapter.ID() != "ws(s):plain" {
		t.Fatalf("expected fallback to ws(s):plain, got %s", adapter.ID())
	}

	reloaded, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if got := GetCachedTransport(reloaded, KindTCP); got != "ws(s):plain" {
		t.Fatalf("cached tcp transport = %q, want ws(s):plain", got)
	}
}

func TestDetectFallsBackToLongPollWhenUpgradeStripped(t *testing.T) {
	setupTempHome(t)
	const token = "longpoll-fallback-token"
	rs := startTestServer(t, token)
	rawBlockedAddr := startMagicBlockingProxy(t, rs.addr)
	upgradeStrippedAddr := startUpgradeStrippingProxy(t, rawBlockedAddr)

	cfg, err := ConfigureServer(upgradeStrippedAddr, token, true, true)
	if err != nil {
		t.Fatalf("ConfigureServer: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	adapter, err := ResolveTransport(ctx, cfg, KindTCP, "")
	if err != nil {
		t.Fatalf("ResolveTransport with Upgrade stripped: %v", err)
	}
	if adapter.Tier() != "b3" {
		t.Fatalf("expected fallback to b3 long-poll, got %s (%s)", adapter.ID(), adapter.Tier())
	}

	reloaded, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if got := GetCachedTransport(reloaded, KindTCP); got != adapter.ID() {
		t.Fatalf("cached tcp transport = %q, want %q", got, adapter.ID())
	}
}

func TestDetectFallsBackToWSWhenRawTCPBlocked(t *testing.T) {
	setupTempHome(t)
	const token = "raw-blocked-token"
	rs := startTestServer(t, token)
	rawBlockedAddr := startMagicBlockingProxy(t, rs.addr)

	cfg, err := ConfigureServer(rawBlockedAddr, token, true, true)
	if err != nil {
		t.Fatalf("ConfigureServer: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	adapter, err := ResolveTransport(ctx, cfg, KindTCP, "")
	if err != nil {
		t.Fatalf("ResolveTransport with raw TCP blocked: %v", err)
	}
	if adapter.ID() != "ws(s):tls" {
		t.Fatalf("expected fallback to ws(s):tls, got %s", adapter.ID())
	}
}

func TestDetectDoesNotFallbackOnUnauthorized(t *testing.T) {
	setupTempHome(t)
	rs := startTestServer(t, "correct-token")

	cfg, err := ConfigureServer(rs.addr, "wrong-token", true, true)
	if err != nil {
		t.Fatalf("ConfigureServer: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	_, err = ResolveTransport(ctx, cfg, KindTCP, "")
	if !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("ResolveTransport with wrong token err = %v, want ErrUnauthorized", err)
	}

	reloaded, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if got := GetCachedTransport(reloaded, KindTCP); got != "" {
		t.Fatalf("unauthorized probe must not cache transport, got %q", got)
	}
}

func TestDetectUsesCacheAndReResolvesWhenCachedDies(t *testing.T) {
	setupTempHome(t)
	const token = "reresolve-token"
	rs := startTestServer(t, token)
	proxyAddr := startMagicBlockingProxy(t, startTLSBlockingProxy(t, rs.addr))

	cfg, err := ConfigureServer(proxyAddr, token, true, true)
	if err != nil {
		t.Fatalf("ConfigureServer: %v", err)
	}
	if err := SetCachedTransport(cfg, KindTCP, "ws(s):tls"); err != nil {
		t.Fatalf("SetCachedTransport: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	cachedAdapter, err := ResolveTransport(ctx, cfg, KindTCP, "")
	if err != nil {
		t.Fatalf("ResolveTransport cached: %v", err)
	}
	if cachedAdapter.ID() != "ws(s):tls" {
		t.Fatalf("expected cached ws(s):tls without probing, got %s", cachedAdapter.ID())
	}

	// Verify the cached transport actually fails to Detect against proxyAddr.
	if err := cachedAdapter.Detect(ctx, cfg.Server, cfg.Token); err == nil {
		t.Fatal("expected ws(s):tls Detect to fail through TLS-blocking proxy")
	}

	// Now ReResolveTransport must clear ws(s):tls and re-detect ws(s):plain.
	newAdapter, err := ReResolveTransport(ctx, cfg, KindTCP, cachedAdapter.ID(), "")
	if err != nil {
		t.Fatalf("ReResolveTransport: %v", err)
	}
	if newAdapter.ID() != "ws(s):plain" {
		t.Fatalf("ReResolveTransport returned %s, want ws(s):plain", newAdapter.ID())
	}

	reloaded, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if got := GetCachedTransport(reloaded, KindTCP); got != "ws(s):plain" {
		t.Fatalf("updated cache = %q, want ws(s):plain", got)
	}
}

func TestDetectTransportOverride(t *testing.T) {
	setupTempHome(t)
	const token = "override-token"
	rs := startTestServer(t, token)
	proxyAddr := startTLSBlockingProxy(t, rs.addr)

	cfg, err := ConfigureServer(rs.addr, token, true, true)
	if err != nil {
		t.Fatalf("ConfigureServer: %v", err)
	}
	if err := SetCachedTransport(cfg, KindTCP, "ws(s):tls"); err != nil {
		t.Fatalf("SetCachedTransport: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// --transport ws forces plain even on dual TLS+plain server, and does NOT overwrite cache.
	a, err := ResolveTransport(ctx, cfg, KindTCP, "ws")
	if err != nil {
		t.Fatalf("ResolveTransport(--transport ws): %v", err)
	}
	if a.ID() != "ws(s):plain" {
		t.Fatalf("got %s, want ws(s):plain", a.ID())
	}
	reloaded, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if got := GetCachedTransport(reloaded, KindTCP); got != "ws(s):tls" {
		t.Fatalf("override unexpectedly changed cache to %q", got)
	}

	// --transport wss against TLS-blocked proxy must fail (no fallback to ws).
	cfgBlocked := &Config{Server: proxyAddr, Token: token}
	if _, err := ResolveTransport(ctx, cfgBlocked, KindTCP, "wss"); err == nil {
		t.Fatal("expected --transport wss to fail when TLS is blocked")
	}

	// --transport ws(s) against TLS-blocked proxy tries wss then falls back to ws without saving cache.
	a, err = ResolveTransport(ctx, cfgBlocked, KindTCP, "ws(s)")
	if err != nil {
		t.Fatalf("ResolveTransport(--transport ws(s)) on TLS-blocked proxy: %v", err)
	}
	if a.ID() != "ws(s):plain" {
		t.Fatalf("got %s, want ws(s):plain", a.ID())
	}

	// Every implemented override must probe cleanly against the test server.
	for _, ov := range []string{"tcp", "http", "https", "http(s)"} {
		a, err := ResolveTransport(ctx, cfg, KindTCP, ov)
		if err != nil {
			t.Fatalf("override %q err = %v; adapter should detect against test server", ov, err)
		}
		if a == nil {
			t.Fatalf("override %q returned nil adapter without error", ov)
		}
	}

	// Incompatible or unknown overrides return error.
	if _, err := ResolveTransport(ctx, cfg, KindTCP, "udp"); err == nil || !strings.Contains(err.Error(), "does not support") {
		t.Fatalf("override udp for KindTCP err = %v, want incompatibility error", err)
	}
	if _, err := ResolveTransport(ctx, cfg, KindTCP, "quic"); err == nil || !strings.Contains(err.Error(), "unknown transport") {
		t.Fatalf("override quic err = %v, want unknown transport error", err)
	}
}

func TestOverrideDoesNotProbeTwiceOrClearCacheOnFailure(t *testing.T) {
	setupTempHome(t)
	forceNonTTYStdin(t)

	const token = "override-no-reprobe-token"
	rs := startTestServer(t, token)
	proxyAddr := startTLSBlockingProxy(t, rs.addr)

	cfg, err := ConfigureServer(proxyAddr, token, true, true)
	if err != nil {
		t.Fatalf("ConfigureServer: %v", err)
	}
	if err := SetCachedTransport(cfg, KindTCP, "ws(s):plain"); err != nil {
		t.Fatalf("SetCachedTransport: %v", err)
	}

	// RunUse with --transport wss against TLS-blocking proxy must fail without falling back or deleting cache.
	if err := RunUse(context.Background(), []string{"--transport", "wss"}); err == nil {
		t.Fatal("expected RunUse --transport wss to fail against TLS-blocking proxy")
	}

	reloaded, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if got := GetCachedTransport(reloaded, KindTCP); got != "ws(s):plain" {
		t.Fatalf("--transport override modified cache to %q, want ws(s):plain", got)
	}
}

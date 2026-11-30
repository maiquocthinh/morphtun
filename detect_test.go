package main

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestDetectSkipsUnimplementedAndPrefersWSS(t *testing.T) {
	setupTempHome(t)
	const token = "detect-token-1"
	rs := startTestServer(t, token)

	// Verify matrix filtering: rawUDP is excluded for KindTCP; rawTCP is excluded for KindUDP.
	tcpAdapters := adaptersForKind(KindTCP)
	if len(tcpAdapters) != 5 {
		t.Fatalf("expected 5 adapters for KindTCP (excluding rawUDP), got %d", len(tcpAdapters))
	}
	for _, a := range tcpAdapters {
		if a.ID() == "udp" {
			t.Fatal("KindTCP must not include rawUDPAdapter")
		}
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
		if !a.Implemented() {
			t.Fatalf("adapter %s (%s) should be Implemented() for KindUDP", a.ID(), a.Tier())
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

	reloaded, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if got := GetCachedTransport(reloaded, KindTCP); got != "tcp" {
		t.Fatalf("persisted tcp cache = %q, want tcp", got)
	}

	// KindUDP picks b1 ("udp") when UDP is reachable.
	udpAdapter, err := ResolveTransport(ctx, reloaded, KindUDP, "")
	if err != nil {
		t.Fatalf("ResolveTransport KindUDP: %v", err)
	}
	if udpAdapter.ID() != "udp" || udpAdapter.Tier() != "b1" {
		t.Fatalf("got udp adapter %s (%s), want udp (b1)", udpAdapter.ID(), udpAdapter.Tier())
	}
	reloaded, err = LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig 2: %v", err)
	}
	if GetCachedTransport(reloaded, KindTCP) != "tcp" || GetCachedTransport(reloaded, KindUDP) != "udp" {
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

func TestDetectUDPFallbackChain(t *testing.T) {
	t.Run("udp_blocked_falls_back_to_wss", func(t *testing.T) {
		setupTempHome(t)
		const token = "udp-fallback-wss"
		rs := startTestServer(t, token)
		proxyAddr := startUDPBlockedProxy(t, rs.addr)

		cfg, err := ConfigureServer(proxyAddr, token, true, true)
		if err != nil {
			t.Fatalf("ConfigureServer: %v", err)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()

		adapter, err := ResolveTransport(ctx, cfg, KindUDP, "")
		if err != nil {
			t.Fatalf("ResolveTransport KindUDP: %v", err)
		}
		if adapter.ID() != "ws(s):tls" || adapter.Tier() != "b2" {
			t.Fatalf("got %s (%s), want ws(s):tls (b2)", adapter.ID(), adapter.Tier())
		}

		reloaded, err := LoadConfig()
		if err != nil {
			t.Fatalf("LoadConfig: %v", err)
		}
		if got := GetCachedTransport(reloaded, KindUDP); got != "ws(s):tls" {
			t.Fatalf("cached udp transport = %q, want ws(s):tls", got)
		}
	})

	t.Run("udp_and_tls_blocked_falls_back_to_ws", func(t *testing.T) {
		setupTempHome(t)
		const token = "udp-fallback-ws"
		rs := startTestServer(t, token)
		tlsBlocked := startTLSBlockingProxy(t, rs.addr)
		proxyAddr := startUDPBlockedProxy(t, tlsBlocked)

		cfg, err := ConfigureServer(proxyAddr, token, true, true)
		if err != nil {
			t.Fatalf("ConfigureServer: %v", err)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()

		adapter, err := ResolveTransport(ctx, cfg, KindUDP, "")
		if err != nil {
			t.Fatalf("ResolveTransport KindUDP: %v", err)
		}
		if adapter.ID() != "ws(s):plain" || adapter.Tier() != "b2" {
			t.Fatalf("got %s (%s), want ws(s):plain (b2)", adapter.ID(), adapter.Tier())
		}

		reloaded, err := LoadConfig()
		if err != nil {
			t.Fatalf("LoadConfig: %v", err)
		}
		if got := GetCachedTransport(reloaded, KindUDP); got != "ws(s):plain" {
			t.Fatalf("cached udp transport = %q, want ws(s):plain", got)
		}
	})

	t.Run("udp_blocked_and_upgrade_stripped_falls_back_to_http", func(t *testing.T) {
		setupTempHome(t)
		const token = "udp-fallback-http"
		rs := startTestServer(t, token)
		upgradeStripped := startUpgradeStrippingProxy(t, rs.addr)
		proxyAddr := startUDPBlockedProxy(t, upgradeStripped)

		cfg, err := ConfigureServer(proxyAddr, token, true, true)
		if err != nil {
			t.Fatalf("ConfigureServer: %v", err)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()

		adapter, err := ResolveTransport(ctx, cfg, KindUDP, "")
		if err != nil {
			t.Fatalf("ResolveTransport KindUDP: %v", err)
		}
		if adapter.Tier() != "b3" || !strings.HasPrefix(adapter.ID(), "http(s):") {
			t.Fatalf("got %s (%s), want b3 http(s)", adapter.ID(), adapter.Tier())
		}

		reloaded, err := LoadConfig()
		if err != nil {
			t.Fatalf("LoadConfig: %v", err)
		}
		if got := GetCachedTransport(reloaded, KindUDP); got != adapter.ID() {
			t.Fatalf("cached udp transport = %q, want %q", got, adapter.ID())
		}
	})
}

func TestDetectUDPDoesNotFallbackOnUnauthorized(t *testing.T) {
	setupTempHome(t)
	rs := startTestServer(t, "correct-token")

	tcpLn, udpPC, _ := bindMatchingTCPAndUDP(t)

	var (
		udpProbes atomic.Int32
		tcpConns  atomic.Int32
		wg        sync.WaitGroup
	)

	wg.Add(1)
	go func() {
		defer wg.Done()
		buf := make([]byte, udpMaxControlBytes+udpHeaderSize+64)
		for {
			n, clientAddr, err := udpPC.ReadFrom(buf)
			if err != nil {
				return
			}
			udpProbes.Add(1)
			up, err := net.DialTimeout("udp", rs.addr, 2*time.Second)
			if err != nil {
				continue
			}
			_ = up.SetDeadline(time.Now().Add(2 * time.Second))
			if _, err := up.Write(buf[:n]); err == nil {
				rn, rerr := up.Read(buf)
				if rerr == nil && rn > 0 {
					_, _ = udpPC.WriteTo(buf[:rn], clientAddr)
				}
			}
			_ = up.Close()
		}
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := tcpLn.Accept()
			if err != nil {
				return
			}
			tcpConns.Add(1)
			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				defer conn.Close()
				up, err := net.DialTimeout("tcp", rs.addr, 2*time.Second)
				if err != nil {
					return
				}
				defer up.Close()
				var copyWG sync.WaitGroup
				copyWG.Add(2)
				go func() {
					defer copyWG.Done()
					_, _ = io.Copy(up, conn)
				}()
				go func() {
					defer copyWG.Done()
					_, _ = io.Copy(conn, up)
				}()
				copyWG.Wait()
			}(c)
		}
	}()

	t.Cleanup(func() {
		_ = udpPC.Close()
		_ = tcpLn.Close()
		wg.Wait()
	})

	cfg, err := ConfigureServer(tcpLn.Addr().String(), "wrong-token", true, true)
	if err != nil {
		t.Fatalf("ConfigureServer: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	_, err = ResolveTransport(ctx, cfg, KindUDP, "")
	if !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("ResolveTransport KindUDP with wrong token err = %v, want ErrUnauthorized", err)
	}
	if got := udpProbes.Load(); got != 1 {
		t.Fatalf("expected exactly 1 UDP probe before stopping on 401, got %d", got)
	}
	if got := tcpConns.Load(); got != 0 {
		t.Fatalf("expected 0 TCP fallback connections after UDP 401, got %d", got)
	}

	reloaded, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if got := GetCachedTransport(reloaded, KindUDP); got != "" {
		t.Fatalf("unauthorized UDP probe must not cache transport, got %q", got)
	}
}

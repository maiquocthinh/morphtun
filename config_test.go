package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

func TestConfigAtomicWriteAndPermissions(t *testing.T) {
	home := setupTempHome(t)

	cfg := &Config{
		Server: "relay.example.com:33333",
		Token:  "secret-token-123",
		Transport: map[string]string{
			"tcp": "ws(s):tls",
		},
		LastUseService: "minecraft",
	}
	if err := SaveConfig(cfg); err != nil {
		t.Fatalf("SaveConfig initial: %v", err)
	}

	dir := filepath.Join(home, ".morphtun")
	cfgPath := filepath.Join(dir, "config.json")

	// Verify no leftover temp files.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir(%s): %v", dir, err)
	}
	if len(entries) != 1 || entries[0].Name() != "config.json" {
		names := make([]string, len(entries))
		for i, e := range entries {
			names[i] = e.Name()
		}
		t.Fatalf("expected only config.json in %s, got %v", dir, names)
	}

	// Verify Unix permissions (0700 dir, 0600 file).
	if runtime.GOOS != "windows" {
		dirInfo, err := os.Stat(dir)
		if err != nil {
			t.Fatalf("Stat(%s): %v", dir, err)
		}
		if perm := dirInfo.Mode().Perm(); perm != 0o700 {
			t.Fatalf("config dir perm = %o, want 0700", perm)
		}
		fileInfo, err := os.Stat(cfgPath)
		if err != nil {
			t.Fatalf("Stat(%s): %v", cfgPath, err)
		}
		if perm := fileInfo.Mode().Perm(); perm != 0o600 {
			t.Fatalf("config.json perm = %o, want 0600", perm)
		}
	}

	// Overwrite atomically and verify new contents.
	cfg.Token = "updated-token-456"
	if err := SaveConfig(cfg); err != nil {
		t.Fatalf("SaveConfig overwrite: %v", err)
	}
	loaded, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if loaded.Token != "updated-token-456" || loaded.Server != cfg.Server || loaded.LastUseService != "minecraft" {
		t.Fatalf("unexpected loaded config: %+v", loaded)
	}

	// Concurrent SaveConfig calls must leave valid JSON and no temp files.
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			c := &Config{
				Server: "relay.example.com:33333",
				Token:  fmt.Sprintf("tok-%d", idx),
				Transport: map[string]string{
					"tcp": "ws(s):tls",
				},
			}
			if err := SaveConfig(c); err != nil {
				t.Errorf("concurrent SaveConfig(%d): %v", idx, err)
			}
		}(i)
	}
	wg.Wait()

	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("ReadFile(%s): %v", cfgPath, err)
	}
	var parsed Config
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("config.json corrupted after concurrent saves: %v\nraw: %s", err, raw)
	}
	entries, err = os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir after concurrent saves: %v", err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".tmp-") {
			t.Fatalf("leftover atomic temp file: %s", e.Name())
		}
	}
}

func TestLoadConfigMissing(t *testing.T) {
	setupTempHome(t)
	_, err := LoadConfig()
	if !errors.Is(err, ErrConfigMissing) {
		t.Fatalf("LoadConfig on empty home err = %v, want ErrConfigMissing", err)
	}
}

func TestConfigureServerCacheResetAndPreservation(t *testing.T) {
	setupTempHome(t)

	// Initial config without --server must fail.
	if _, err := ConfigureServer("", "tok", false, true); !errors.Is(err, ErrConfigMissing) {
		t.Fatalf("initial ConfigureServer without server err = %v, want ErrConfigMissing", err)
	}

	// Initial config with server, without token (allowed by SPEC.md).
	cfg, err := ConfigureServer("host1.example.com:33333", "", true, false)
	if err != nil {
		t.Fatalf("ConfigureServer initial without token: %v", err)
	}
	if cfg.Server != "host1.example.com:33333" || cfg.Token != "" {
		t.Fatalf("unexpected initial cfg: %+v", cfg)
	}

	// Populate cache and last_use_service and token.
	if err := SetCachedTransport(cfg, KindTCP, "ws(s):tls"); err != nil {
		t.Fatalf("SetCachedTransport: %v", err)
	}
	if err := UpdateLastUseService(cfg, "web"); err != nil {
		t.Fatalf("UpdateLastUseService: %v", err)
	}
	cfg, err = ConfigureServer("host1.example.com:33333", "tok-1", true, true)
	if err != nil {
		t.Fatalf("ConfigureServer same server with token: %v", err)
	}
	if cfg.Token != "tok-1" || GetCachedTransport(cfg, KindTCP) != "ws(s):tls" || cfg.LastUseService != "web" {
		t.Fatalf("same-server update unexpectedly cleared state: %+v", cfg)
	}

	// Token-only update (hasServer=false) also preserves server & cache.
	cfg, err = ConfigureServer("", "tok-2", false, true)
	if err != nil {
		t.Fatalf("ConfigureServer token-only: %v", err)
	}
	if cfg.Token != "tok-2" || cfg.Server != "host1.example.com:33333" || GetCachedTransport(cfg, KindTCP) != "ws(s):tls" {
		t.Fatalf("token-only update unexpectedly changed state: %+v", cfg)
	}

	// Changing to a DIFFERENT server must clear transport cache, last_use_service, and old token (if no token passed).
	cfg, err = ConfigureServer("host2.example.com:44444", "", true, false)
	if err != nil {
		t.Fatalf("ConfigureServer new server without token: %v", err)
	}
	if cfg.Server != "host2.example.com:44444" {
		t.Fatalf("Server = %q, want host2.example.com:44444", cfg.Server)
	}
	if len(cfg.Transport) != 0 {
		t.Fatalf("Transport cache was NOT cleared on server change: %+v", cfg.Transport)
	}
	if cfg.LastUseService != "" {
		t.Fatalf("LastUseService was NOT cleared on server change: %q", cfg.LastUseService)
	}
	if cfg.Token != "" {
		t.Fatalf("old Token was NOT cleared on server change without --token: %q", cfg.Token)
	}

	// Changing server WITH new token clears old cache/last_use_service and sets new token.
	if err := SetCachedTransport(cfg, KindTCP, "ws(s):plain"); err != nil {
		t.Fatalf("SetCachedTransport: %v", err)
	}
	if err := UpdateLastUseService(cfg, "ssh"); err != nil {
		t.Fatalf("UpdateLastUseService: %v", err)
	}
	cfg, err = ConfigureServer("host3.example.com:55555", "tok-3", true, true)
	if err != nil {
		t.Fatalf("ConfigureServer host3 with token: %v", err)
	}
	if cfg.Server != "host3.example.com:55555" || cfg.Token != "tok-3" || len(cfg.Transport) != 0 || cfg.LastUseService != "" {
		t.Fatalf("server change with token left stale fields: %+v", cfg)
	}

	// Reload from disk to confirm persistence.
	reloaded, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig after server change: %v", err)
	}
	if reloaded.Server != "host3.example.com:55555" || reloaded.Token != "tok-3" || len(reloaded.Transport) != 0 || reloaded.LastUseService != "" {
		t.Fatalf("persisted config mismatch: %+v", reloaded)
	}
}

func TestClearCachedTransportIfMatch(t *testing.T) {
	setupTempHome(t)
	cfg, err := ConfigureServer("127.0.0.1:8080", "t", true, true)
	if err != nil {
		t.Fatalf("ConfigureServer: %v", err)
	}
	if err := SetCachedTransport(cfg, KindTCP, "ws(s):tls"); err != nil {
		t.Fatalf("SetCachedTransport: %v", err)
	}

	// Mismatched expectedID must not clear.
	cleared, err := ClearCachedTransportIfMatch(cfg, KindTCP, "ws(s):plain")
	if err != nil {
		t.Fatalf("ClearCachedTransportIfMatch mismatch: %v", err)
	}
	if cleared || GetCachedTransport(cfg, KindTCP) != "ws(s):tls" {
		t.Fatalf("mismatched clear modified cache: cleared=%v val=%q", cleared, GetCachedTransport(cfg, KindTCP))
	}

	// Matching expectedID clears and persists.
	cleared, err = ClearCachedTransportIfMatch(cfg, KindTCP, "ws(s):tls")
	if err != nil {
		t.Fatalf("ClearCachedTransportIfMatch match: %v", err)
	}
	if !cleared || GetCachedTransport(cfg, KindTCP) != "" {
		t.Fatalf("matching clear did not clear cache: cleared=%v val=%q", cleared, GetCachedTransport(cfg, KindTCP))
	}
	reloaded, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if GetCachedTransport(reloaded, KindTCP) != "" {
		t.Fatalf("persisted cache still has %q", GetCachedTransport(reloaded, KindTCP))
	}
}

func TestUseSessionDeadPIDFilteringAndPermissions(t *testing.T) {
	home := setupTempHome(t)
	dir := filepath.Join(home, ".morphtun")

	livePID := os.Getpid()
	deadPID := spawnAndExitDeadPID(t)
	if isProcessAlive(deadPID) {
		t.Fatalf("expected dead PID %d to be dead", deadPID)
	}
	if !isProcessAlive(livePID) {
		t.Fatalf("expected current PID %d to be alive", livePID)
	}

	livePath, err := WriteUseSession(UseSession{
		Service: "default",
		Listen:  "127.0.0.1:25565",
		Server:  "relay.example.com:33333",
		PID:     livePID,
	})
	if err != nil {
		t.Fatalf("WriteUseSession live: %v", err)
	}

	deadPath, err := WriteUseSession(UseSession{
		Service: "stale",
		Listen:  "127.0.0.1:25566",
		Server:  "relay.example.com:33333",
		PID:     deadPID,
	})
	if err != nil {
		t.Fatalf("WriteUseSession dead: %v", err)
	}

	if runtime.GOOS != "windows" {
		fi, err := os.Stat(livePath)
		if err != nil {
			t.Fatalf("Stat(%s): %v", livePath, err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("use session perm = %o, want 0600", fi.Mode().Perm())
		}
	}

	// Also drop a malformed use-bad.json and unrelated file; neither should crash listing.
	if err := os.WriteFile(filepath.Join(dir, "use-bad.json"), []byte("{not-json"), 0o600); err != nil {
		t.Fatalf("write malformed file: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "other.txt"), []byte("ignore"), 0o600); err != nil {
		t.Fatalf("write unrelated file: %v", err)
	}

	sessions, err := ListActiveUseSessions()
	if err != nil {
		t.Fatalf("ListActiveUseSessions: %v", err)
	}
	if len(sessions) != 1 {
		t.Fatalf("expected 1 active session, got %d: %+v", len(sessions), sessions)
	}
	if sessions[0].PID != livePID || sessions[0].Service != "default" {
		t.Fatalf("unexpected active session: %+v", sessions[0])
	}

	// Dead PID file must have been removed from disk.
	if _, err := os.Stat(deadPath); !os.IsNotExist(err) {
		t.Fatalf("dead session file %s still exists (stat err=%v)", deadPath, err)
	}

	// RemoveUseSession removes live file and is idempotent.
	if err := RemoveUseSession(livePID); err != nil {
		t.Fatalf("RemoveUseSession: %v", err)
	}
	if err := RemoveUseSession(livePID); err != nil {
		t.Fatalf("RemoveUseSession second call: %v", err)
	}
	if _, err := os.Stat(livePath); !os.IsNotExist(err) {
		t.Fatalf("live session file %s still exists after removal", livePath)
	}
}

func TestConfigParsersAndValidators(t *testing.T) {
	if got, err := parseServerAddr("example.com:8080"); err != nil || got != "example.com:8080" {
		t.Fatalf("parseServerAddr valid = (%q, %v)", got, err)
	}
	if got, err := parseServerAddr("[::1]:33333"); err != nil || got != "[::1]:33333" {
		t.Fatalf("parseServerAddr IPv6 = (%q, %v)", got, err)
	}
	for _, bad := range []string{"", "example.com", "https://example.com:8080", "example.com:8080/path", "example.com:0", "example.com:65536", ":8080", "a b:8080"} {
		if _, err := parseServerAddr(bad); err == nil {
			t.Errorf("parseServerAddr(%q) succeeded, want error", bad)
		}
	}

	if addr, port, err := parseLocalTarget(":25565"); err != nil || addr != "127.0.0.1:25565" || port != 25565 {
		t.Fatalf("parseLocalTarget(:25565) = (%q, %d, %v)", addr, port, err)
	}
	if addr, port, err := parseLocalTarget("10.0.0.5:80"); err != nil || addr != "10.0.0.5:80" || port != 80 {
		t.Fatalf("parseLocalTarget(10.0.0.5:80) = (%q, %d, %v)", addr, port, err)
	}
	for _, bad := range []string{"", "localhost", "tcp://127.0.0.1:80", "127.0.0.1:0", "127.0.0.1:70000"} {
		if _, _, err := parseLocalTarget(bad); err == nil {
			t.Errorf("parseLocalTarget(%q) succeeded, want error", bad)
		}
	}

	for _, good := range []string{"default", "web-1.prod_01", "a"} {
		if err := validateServiceName(good); err != nil {
			t.Errorf("validateServiceName(%q) err = %v", good, err)
		}
	}
	for _, bad := range []string{"", "bad/name", "bad space", strings.Repeat("a", 65)} {
		if err := validateServiceName(bad); err == nil {
			t.Errorf("validateServiceName(%q) succeeded, want error", bad)
		}
	}
}

func TestIsTTYRejectsDevNullAndPipe(t *testing.T) {
	devNull, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatalf("open %s: %v", os.DevNull, err)
	}
	defer devNull.Close()

	orig := os.Stdin
	os.Stdin = devNull
	t.Cleanup(func() {
		os.Stdin = orig
	})

	if IsTTY() {
		t.Fatalf("IsTTY() returned true for %s, want false", os.DevNull)
	}

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	defer r.Close()
	defer w.Close()

	os.Stdin = r
	if IsTTY() {
		t.Fatal("IsTTY() returned true for pipe, want false")
	}
}

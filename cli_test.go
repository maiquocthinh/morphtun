package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestCLIRequiresConfigBeforeExposeUseStatus(t *testing.T) {
	setupTempHome(t)
	forceNonTTYStdin(t)

	for _, cmd := range [][]string{
		{"expose", "127.0.0.1:8080"},
		{"use"},
		{"status"},
	} {
		err := runCLI(context.Background(), cmd)
		if !errors.Is(err, ErrConfigMissing) {
			t.Fatalf("runCLI(%v) err = %v, want ErrConfigMissing", cmd, err)
		}
	}

	if err := runCLI(context.Background(), []string{"--transport", "ws", "config", "--server", "127.0.0.1:8080"}); err == nil {
		t.Fatal("expected --transport with config command to be rejected")
	}
}

func TestCLIExposeAutoGeneratesUniqueNamesAndSupportsExplicit(t *testing.T) {
	setupTempHome(t)
	forceNonTTYStdin(t)

	const token = "cli-expose-token"
	rs := startTestServer(t, token)
	echoAddr, _, stopEcho := startTCPEchoServer(t)
	defer stopEcho()

	// 1. Config without token: non-TTY expose must fail with ErrTokenMissing + ErrNonTTYInput.
	if err := runCLI(context.Background(), []string{"config", "--server", rs.addr}); err != nil {
		t.Fatalf("runCLI config without token: %v", err)
	}
	err := runCLI(context.Background(), []string{"expose", echoAddr})
	if !errors.Is(err, ErrTokenMissing) || !errors.Is(err, ErrNonTTYInput) {
		t.Fatalf("non-TTY expose without token err = %v, want ErrTokenMissing + ErrNonTTYInput", err)
	}

	// 2. Configure with token.
	if err := runCLI(context.Background(), []string{"config", "--server", rs.addr, "--token", token}); err != nil {
		t.Fatalf("runCLI config with token: %v", err)
	}

	// 3. First unnamed expose in non-TTY auto-generates a meaningful name and prints 2 shareable lines.
	exp1Ctx, exp1Cancel := context.WithCancel(context.Background())
	exp1Done := make(chan error, 1)
	var svc1 ServiceInfo
	out := captureStdout(t, func() {
		go func() {
			exp1Done <- runCLI(exp1Ctx, []string{"expose", echoAddr})
		}()
		svc1 = waitForSingleServiceOnline(t, rs.addr, token, true, 8*time.Second)
		time.Sleep(50 * time.Millisecond)
	})
	defer func() {
		exp1Cancel()
		if err := <-exp1Done; err != nil {
			t.Errorf("exp1 exit err: %v", err)
		}
	}()

	if !strings.Contains(svc1.Name, "-") || svc1.Name == "default" {
		t.Fatalf("expected auto-generated adjective-noun name, got %q", svc1.Name)
	}
	wantCfgLine := fmt.Sprintf("morphtun config --server %s --token %s", rs.addr, token)
	wantUseLine := fmt.Sprintf("morphtun use %s", svc1.Name)
	if !strings.Contains(out, wantCfgLine) || !strings.Contains(out, wantUseLine) {
		t.Fatalf("expose welcome output missing share lines (%q / %q):\n%s", wantCfgLine, wantUseLine, out)
	}

	// 4. Second unnamed expose in non-TTY also auto-generates a DIFFERENT name without failing.
	exp2Ctx, exp2Cancel := context.WithCancel(context.Background())
	exp2Done := make(chan error, 1)
	go func() {
		exp2Done <- runCLI(exp2Ctx, []string{"expose", echoAddr})
	}()
	defer func() {
		exp2Cancel()
		if err := <-exp2Done; err != nil {
			t.Errorf("exp2 exit err: %v", err)
		}
	}()

	var svc2Name string
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		resp, gerr := (wsAdapter{useTLS: true}).FetchStatus(context.Background(), rs.addr, token)
		if gerr == nil && len(resp) == 2 {
			for _, s := range resp {
				if s.Name != svc1.Name {
					svc2Name = s.Name
				}
			}
			if svc2Name != "" {
				break
			}
		}
		time.Sleep(30 * time.Millisecond)
	}
	if svc2Name == "" || !strings.Contains(svc2Name, "-") || svc2Name == svc1.Name {
		t.Fatalf("expected second distinct auto-generated name, got %q (first=%q)", svc2Name, svc1.Name)
	}

	// 5. Duplicate explicit name -> ErrServiceExists.
	err = runCLI(context.Background(), []string{"expose", svc1.Name, echoAddr})
	if !errors.Is(err, ErrServiceExists) {
		t.Fatalf("duplicate service name err = %v, want ErrServiceExists", err)
	}

	// 6. Explicit new name "svc-custom" -> succeeds.
	exp3Ctx, exp3Cancel := context.WithCancel(context.Background())
	exp3Done := make(chan error, 1)
	go func() {
		exp3Done <- runCLI(exp3Ctx, []string{"expose", "svc-custom", echoAddr})
	}()
	defer func() {
		exp3Cancel()
		if err := <-exp3Done; err != nil {
			t.Errorf("exp3 exit err: %v", err)
		}
	}()
	waitForServiceOnline(t, rs.addr, token, "svc-custom", true, 8*time.Second)

	// Verify /status JSON contains all 3 names cleanly.
	svcs, err := (wsAdapter{useTLS: true}).FetchStatus(context.Background(), rs.addr, token)
	if err != nil || len(svcs) != 3 {
		raw, _ := json.Marshal(svcs)
		t.Fatalf("expected 3 services, got %s (err=%v)", raw, err)
	}
	_ = http.StatusOK
}

func TestCLIUseNonTTYSelectionAndAmbiguousPortRules(t *testing.T) {
	setupTempHome(t)
	forceNonTTYStdin(t)

	const token = "cli-use-token"
	rs := startTestServer(t, token)
	echoAddr, echoPort, stopEcho := startTCPEchoServer(t)
	defer stopEcho()
	echoAddr2, echoPort2, stopEcho2 := startTCPEchoServer(t)
	defer stopEcho2()

	cfg, err := ConfigureServer(rs.addr, token, true, true)
	if err != nil {
		t.Fatalf("ConfigureServer: %v", err)
	}

	// 0 services online -> ErrServiceOffline.
	if err := runCLI(context.Background(), []string{"use"}); !errors.Is(err, ErrServiceOffline) {
		t.Fatalf("use with 0 services err = %v, want ErrServiceOffline", err)
	}

	// Register 2 services sharing the SAME source_port (echoPort): svc-a and svc-b.
	expACtx, expACancel := context.WithCancel(context.Background())
	expADone := make(chan error, 1)
	go func() { expADone <- RunExpose(expACtx, []string{"svc-a", echoAddr}) }()
	defer func() { expACancel(); <-expADone }()
	waitForServiceOnline(t, rs.addr, token, "svc-a", true, 8*time.Second)

	expBCtx, expBCancel := context.WithCancel(context.Background())
	expBDone := make(chan error, 1)
	go func() { expBDone <- RunExpose(expBCtx, []string{"svc-b", echoAddr}) }()
	defer func() { expBCancel(); <-expBDone }()
	waitForServiceOnline(t, rs.addr, token, "svc-b", true, 8*time.Second)

	// Also register svc-c on unique source_port (echoPort2).
	expCCtx, expCCancel := context.WithCancel(context.Background())
	expCDone := make(chan error, 1)
	go func() { expCDone <- RunExpose(expCCtx, []string{"svc-c", echoAddr2}) }()
	defer func() { expCCancel(); <-expCDone }()
	waitForServiceOnline(t, rs.addr, token, "svc-c", true, 8*time.Second)

	// 1. Passing shared source port (echoPort) without service name must fail with ErrAmbiguousPort.
	err = runCLI(context.Background(), []string{"use", strconv.Itoa(echoPort)})
	if !errors.Is(err, ErrAmbiguousPort) {
		t.Fatalf("use ambiguous port %d err = %v, want ErrAmbiguousPort", echoPort, err)
	}
	if !strings.Contains(err.Error(), "svc-a") || !strings.Contains(err.Error(), "svc-b") || !strings.Contains(err.Error(), "morphtun use <name>") {
		t.Fatalf("ambiguous port error missing service names/hint: %v", err)
	}

	// 2. Non-existent explicit service name -> ErrServiceOffline.
	if err := runCLI(context.Background(), []string{"use", "no-such-svc"}); !errors.Is(err, ErrServiceOffline) {
		t.Fatalf("use missing service err = %v, want ErrServiceOffline", err)
	}

	// 3. >=2 services without last_use_service in non-TTY -> ErrNonTTYInput listing services.
	err = runCLI(context.Background(), []string{"use"})
	if !errors.Is(err, ErrNonTTYInput) {
		t.Fatalf("use with >=2 services in non-TTY err = %v, want ErrNonTTYInput", err)
	}
	if !strings.Contains(err.Error(), "svc-a") || !strings.Contains(err.Error(), "svc-b") {
		t.Fatalf("expected service names in error, got: %v", err)
	}

	// 4. Stale last_use_service (not online) in non-TTY -> ErrNonTTYInput.
	if err := UpdateLastUseService(cfg, "gone-service"); err != nil {
		t.Fatalf("UpdateLastUseService stale: %v", err)
	}
	if err := runCLI(context.Background(), []string{"use"}); !errors.Is(err, ErrNonTTYInput) {
		t.Fatalf("use with stale last_use_service err = %v, want ErrNonTTYInput", err)
	}

	// 5. Explicit `use svc-a <usePort>` works in non-TTY and remembers "svc-a".
	usePort := reserveFreePort(t)
	useAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(usePort))
	useCtx, useCancel := context.WithCancel(context.Background())
	useDone := make(chan error, 1)
	go func() {
		useDone <- runCLI(useCtx, []string{"use", "svc-a", strconv.Itoa(usePort)})
	}()
	waitForTCPReady(t, useAddr, 8*time.Second)
	useCancel()
	if err := <-useDone; err != nil {
		t.Fatalf("use svc-a <port> err: %v", err)
	}
	reloaded, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if reloaded.LastUseService != "svc-a" {
		t.Fatalf("LastUseService = %q, want svc-a", reloaded.LastUseService)
	}

	// 6. Subsequent `use <anotherPort>` (not matching any source_port) uses remembered "svc-a".
	usePort2 := reserveFreePort(t)
	useAddr2 := net.JoinHostPort("127.0.0.1", strconv.Itoa(usePort2))
	useCtx2, useCancel2 := context.WithCancel(context.Background())
	useDone2 := make(chan error, 1)
	go func() {
		useDone2 <- runCLI(useCtx2, []string{"use", strconv.Itoa(usePort2)})
	}()
	waitForTCPReady(t, useAddr2, 8*time.Second)
	useCancel2()
	if err := <-useDone2; err != nil {
		t.Fatalf("use with remembered last_use_service err: %v", err)
	}

	// 7. Unique source_port match (`use <echoPort2>`) selects svc-c automatically (remembering svc-c),
	//    failing at bind here ONLY because echoAddr2 already holds echoPort2 on 127.0.0.1 —
	//    verifying selection happened & LastUseService updated to "svc-c"!
	err = runCLI(context.Background(), []string{"use", strconv.Itoa(echoPort2)})
	if err == nil || !strings.Contains(err.Error(), "already be in use") {
		t.Fatalf("expected svc-c bind attempt on occupied port %d, got err=%v", echoPort2, err)
	}
	reloaded, err = LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig 2: %v", err)
	}
	if reloaded.LastUseService != "svc-c" {
		t.Fatalf("LastUseService = %q after unique port match, want svc-c", reloaded.LastUseService)
	}
}

func TestCLIStatusWithoutTokenReadsLocalUseAndCleansDeadPID(t *testing.T) {
	setupTempHome(t)
	forceNonTTYStdin(t)

	// Configure server WITHOUT token.
	if err := runCLI(context.Background(), []string{"config", "--server", "relay.example.com:33333"}); err != nil {
		t.Fatalf("runCLI config without token: %v", err)
	}

	livePID := os.Getpid()
	deadPID := spawnAndExitDeadPID(t)

	if _, err := WriteUseSession(UseSession{
		Service: "minecraft",
		Listen:  "127.0.0.1:25565",
		Server:  "relay.example.com:33333",
		PID:     livePID,
	}); err != nil {
		t.Fatalf("WriteUseSession live: %v", err)
	}
	deadPath, err := WriteUseSession(UseSession{
		Service: "dead-svc",
		Listen:  "127.0.0.1:25566",
		Server:  "relay.example.com:33333",
		PID:     deadPID,
	})
	if err != nil {
		t.Fatalf("WriteUseSession dead: %v", err)
	}
	defer RemoveUseSession(livePID)

	var statusErr error
	out := captureStdout(t, func() {
		statusErr = runCLI(context.Background(), []string{"status"})
	})
	if statusErr != nil {
		t.Fatalf("status without token returned error: %v", statusErr)
	}

	if !strings.Contains(out, "relay.example.com:33333") {
		t.Fatalf("status output missing server address:\n%s", out)
	}
	if !strings.Contains(out, "token missing") {
		t.Fatalf("status output missing token-missing hint:\n%s", out)
	}
	if !strings.Contains(out, fmt.Sprintf("minecraft -> 127.0.0.1:25565 (server: relay.example.com:33333, pid: %d)", livePID)) {
		t.Fatalf("status output missing local USE session:\n%s", out)
	}
	if strings.Contains(out, "dead-svc") {
		t.Fatalf("status output included dead PID session:\n%s", out)
	}
	if _, err := os.Stat(deadPath); !os.IsNotExist(err) {
		t.Fatalf("status did not clean up dead use-%d.json", deadPID)
	}
}

func TestCLIStatusWithTokenShowsServerExposeAndUse(t *testing.T) {
	setupTempHome(t)
	forceNonTTYStdin(t)

	const token = "cli-status-token"
	rs := startTestServer(t, token)
	echoAddr, echoPort, stopEcho := startTCPEchoServer(t)
	defer stopEcho()

	if err := runCLI(context.Background(), []string{"config", "--server", rs.addr, "--token", token}); err != nil {
		t.Fatalf("runCLI config: %v", err)
	}

	expCtx, expCancel := context.WithCancel(context.Background())
	expDone := make(chan error, 1)
	go func() {
		expDone <- runCLI(expCtx, []string{"expose", "web", echoAddr})
	}()
	defer func() {
		expCancel()
		<-expDone
	}()
	waitForServiceOnline(t, rs.addr, token, "web", true, 8*time.Second)

	usePort := reserveFreePort(t)
	useAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(usePort))
	useCtx, useCancel := context.WithCancel(context.Background())
	useDone := make(chan error, 1)
	go func() {
		useDone <- runCLI(useCtx, []string{"use", strconv.Itoa(usePort)})
	}()
	defer func() {
		useCancel()
		<-useDone
	}()
	waitForTCPReady(t, useAddr, 8*time.Second)

	var statusErr error
	out := captureStdout(t, func() {
		statusErr = runCLI(context.Background(), []string{"--transport=wss", "status"})
	})
	if statusErr != nil {
		t.Fatalf("status with token err: %v", statusErr)
	}
	if !strings.Contains(out, "tcp=tcp") || !strings.Contains(out, "override=wss") {
		t.Fatalf("status output missing transport details:\n%s", out)
	}
	if !strings.Contains(out, fmt.Sprintf("- web (source_port: %d,", echoPort)) {
		t.Fatalf("status output missing online exposed service:\n%s", out)
	}
	if !strings.Contains(out, fmt.Sprintf("- web -> %s (server: %s, pid: %d)", useAddr, rs.addr, os.Getpid())) {
		t.Fatalf("status output missing local USE session:\n%s", out)
	}
}

func TestCLIExposeUDPAutoUseStatusAndRejectTCPOverride(t *testing.T) {
	setupTempHome(t)
	forceNonTTYStdin(t)

	const token = "cli-udp-token"
	rs := startTestServer(t, token)
	udpEchoAddr, udpEchoPort, stopUDPEcho := startUDPEchoServer(t)
	defer stopUDPEcho()

	if err := runCLI(context.Background(), []string{"config", "--server", rs.addr, "--token", token}); err != nil {
		t.Fatalf("runCLI config: %v", err)
	}

	// Forcing --transport tcp with expose --udp must fail.
	err := runCLI(context.Background(), []string{"expose", "--udp", "--transport", "tcp", "bad-udp", udpEchoAddr})
	if err == nil || !strings.Contains(err.Error(), "does not support") {
		t.Fatalf("expose --udp --transport tcp err = %v, want transport incompatibility error", err)
	}

	expCtx, expCancel := context.WithCancel(context.Background())
	expDone := make(chan error, 1)
	var expOut string
	expOut = captureStdout(t, func() {
		go func() {
			expDone <- runCLI(expCtx, []string{"expose", "--udp", "game", udpEchoAddr})
		}()
		waitForServiceOnline(t, rs.addr, token, "game", true, 8*time.Second)
		time.Sleep(50 * time.Millisecond)
	})
	defer func() {
		expCancel()
		if err := <-expDone; err != nil {
			t.Errorf("expose --udp exit err: %v", err)
		}
	}()

	if !strings.Contains(expOut, `Exposed UDP "game"`) {
		t.Fatalf("expose --udp stdout missing UDP label:\n%s", expOut)
	}

	svcs, err := (wsAdapter{useTLS: true}).FetchStatus(context.Background(), rs.addr, token)
	if err != nil || len(svcs) != 1 || svcs[0].Name != "game" || svcs[0].Kind != KindUDP || svcs[0].SourcePort != udpEchoPort {
		t.Fatalf("unexpected /status services after expose --udp: %+v (err=%v)", svcs, err)
	}

	// Forcing --transport tcp on use for a udp service must fail.
	err = runCLI(context.Background(), []string{"use", "--transport", "tcp", "game", strconv.Itoa(reserveFreePort(t))})
	if err == nil || !strings.Contains(err.Error(), "does not support") {
		t.Fatalf("use --transport tcp on udp service err = %v, want transport incompatibility error", err)
	}

	// `use` without any UDP flag must auto-detect KindUDP and forward UDP datagrams.
	usePort := reserveFreePort(t)
	useAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(usePort))
	useCtx, useCancel := context.WithCancel(context.Background())
	useDone := make(chan error, 1)
	go func() {
		useDone <- runCLI(useCtx, []string{"use", strconv.Itoa(usePort)})
	}()
	defer func() {
		useCancel()
		if err := <-useDone; err != nil {
			t.Errorf("use udp exit err: %v", err)
		}
	}()

	waitForUDPEchoReady(t, useAddr, 8*time.Second)

	conn, err := net.DialTimeout("udp", useAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial udp useAddr: %v", err)
	}
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
	if _, err := conn.Write([]byte("cli-udp-ping")); err != nil {
		_ = conn.Close()
		t.Fatalf("write udp: %v", err)
	}
	replyBuf := make([]byte, 128)
	n, err := conn.Read(replyBuf)
	_ = conn.Close()
	if err != nil || string(replyBuf[:n]) != "cli-udp-ping" {
		t.Fatalf("udp echo = (%q, %v), want cli-udp-ping", string(replyBuf[:n]), err)
	}

	var statusErr error
	statusOut := captureStdout(t, func() {
		statusErr = runCLI(context.Background(), []string{"status"})
	})
	if statusErr != nil {
		t.Fatalf("status err: %v", statusErr)
	}
	if !strings.Contains(statusOut, "udp=udp") {
		t.Fatalf("status output missing udp transport cache:\n%s", statusOut)
	}
	if !strings.Contains(statusOut, fmt.Sprintf("- game (source_port: %d,", udpEchoPort)) || !strings.Contains(statusOut, "[udp]") {
		t.Fatalf("status output missing [udp] exposed service:\n%s", statusOut)
	}
	if !strings.Contains(statusOut, fmt.Sprintf("- game -> %s (server: %s, pid: %d) [udp]", useAddr, rs.addr, os.Getpid())) {
		t.Fatalf("status output missing [udp] local USE session:\n%s", statusOut)
	}
}

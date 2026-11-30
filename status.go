package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

// --- Status Command ---

func RunStatus(ctx context.Context, args []string) error {
	flags, pos, err := parseFlags(args, map[string]bool{
		"transport": true,
		"help":      false,
	})
	if err != nil {
		return err
	}
	if flags["help"] == "true" {
		return printSubcommandUsage(os.Stdout, "status")
	}
	if len(pos) > 0 {
		return fmt.Errorf("unexpected arguments for status: %s", strings.Join(pos, " "))
	}

	cfg, err := LoadConfig()
	if err != nil {
		return err
	}
	if strings.TrimSpace(cfg.Server) == "" {
		return fmt.Errorf("%w: server is not configured; run `morphtun config --server <domain:port> --token <TOKEN>` first", ErrConfigMissing)
	}

	override := strings.TrimSpace(flags["transport"])
	sessions, sessErr := ListActiveUseSessions()

	var (
		services  []ServiceInfo
		statusErr error
	)
	hasToken := strings.TrimSpace(cfg.Token) != ""
	if hasToken {
		services, statusErr = fetchRemoteStatus(ctx, cfg, override)
	}

	printStatusReport(cfg, override, hasToken, services, statusErr, sessions, sessErr)

	if statusErr != nil {
		return statusErr
	}
	return sessErr
}

func fetchRemoteStatus(ctx context.Context, cfg *Config, override string) ([]ServiceInfo, error) {
	adapter, err := ResolveTransport(ctx, cfg, KindTCP, override)
	if err != nil {
		return nil, err
	}

	services, err := adapter.FetchStatus(ctx, cfg.Server, cfg.Token)
	if err != nil && IsTransportError(err) && override == "" && ctx.Err() == nil {
		newAdapter, reErr := ReResolveTransport(ctx, cfg, KindTCP, adapter.ID(), override)
		if reErr == nil {
			services, err = newAdapter.FetchStatus(ctx, cfg.Server, cfg.Token)
		} else if errors.Is(reErr, ErrUnauthorized) || errors.Is(reErr, context.Canceled) {
			return nil, reErr
		}
	}
	return services, err
}

// --- Output Formatting ---

func printStatusReport(
	cfg *Config,
	override string,
	hasToken bool,
	services []ServiceInfo,
	statusErr error,
	sessions []UseSession,
	sessErr error,
) {
	fmt.Println("SERVER:")
	fmt.Printf("  address:   %s\n", cfg.Server)
	fmt.Printf("  transport: %s\n", formatTransportCache(cfg, override))

	fmt.Println()
	fmt.Println("EXPOSE (online on server):")
	switch {
	case !hasToken:
		fmt.Printf("  (unavailable: token missing — run `morphtun config --server %s --token <TOKEN>` or `morphtun expose`)\n", cfg.Server)
	case statusErr != nil:
		fmt.Printf("  (error: %v)\n", statusErr)
	case len(services) == 0:
		fmt.Println("  (none)")
	default:
		for _, svc := range services {
			connected := "unknown"
			if !svc.ConnectedAt.IsZero() {
				connected = svc.ConnectedAt.UTC().Format(time.RFC3339)
			}
			fmt.Printf("  - %s (source_port: %d, connected_at: %s) [%s]\n", svc.Name, svc.SourcePort, connected, normalizeKind(svc.Kind))
		}
	}

	fmt.Println()
	fmt.Println("USE (local):")
	switch {
	case sessErr != nil:
		fmt.Printf("  (error: %v)\n", sessErr)
	case len(sessions) == 0:
		fmt.Println("  (none)")
	default:
		for _, sess := range sessions {
			fmt.Printf("  - %s -> %s (server: %s, pid: %d) [%s]\n", sess.Service, sess.Listen, sess.Server, sess.PID, normalizeKind(sess.Kind))
		}
	}
}

func formatTransportCache(cfg *Config, override string) string {
	var parts []string
	if tcpID := GetCachedTransport(cfg, KindTCP); tcpID != "" {
		parts = append(parts, "tcp="+tcpID)
	}
	if udpID := GetCachedTransport(cfg, KindUDP); udpID != "" {
		parts = append(parts, "udp="+udpID)
	}
	if override != "" {
		parts = append(parts, "override="+override)
	}
	if len(parts) == 0 {
		return "(not detected yet)"
	}
	return strings.Join(parts, ", ")
}

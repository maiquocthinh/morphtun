package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
)

// --- Entry & CLI Dispatch ---

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := runCLI(ctx, os.Args[1:]); err != nil {
		if errors.Is(err, context.Canceled) && ctx.Err() != nil {
			return
		}
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func runCLI(ctx context.Context, args []string) error {
	if len(args) == 0 {
		printUsage(os.Stderr)
		return errors.New("missing command")
	}

	var (
		preTransport    string
		hasPreTransport bool
		subcmd          string
		subArgs         []string
	)

	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "-h" || arg == "--help":
			printUsage(os.Stdout)
			return nil
		case arg == "help":
			if i+1 < len(args) {
				return printSubcommandUsage(os.Stdout, args[i+1])
			}
			printUsage(os.Stdout)
			return nil
		case arg == "--transport":
			if i+1 >= len(args) {
				return errors.New("flag --transport requires a value")
			}
			i++
			preTransport = args[i]
			hasPreTransport = true
		case strings.HasPrefix(arg, "--transport="):
			preTransport = strings.TrimPrefix(arg, "--transport=")
			hasPreTransport = true
		case strings.HasPrefix(arg, "-"):
			return fmt.Errorf("unknown flag: %s", arg)
		default:
			subcmd = arg
			subArgs = args[i+1:]
		}
		if subcmd != "" {
			break
		}
	}

	if subcmd == "" {
		printUsage(os.Stderr)
		return errors.New("missing command")
	}

	if hasHelpFlag(subArgs) {
		if err := printSubcommandUsage(os.Stdout, subcmd); err != nil {
			return err
		}
		return nil
	}

	if hasPreTransport {
		if strings.TrimSpace(preTransport) == "" {
			return errors.New("flag --transport requires a non-empty value")
		}
		switch subcmd {
		case "expose", "use", "status":
			combined := make([]string, 0, len(subArgs)+2)
			combined = append(combined, "--transport", preTransport)
			combined = append(combined, subArgs...)
			subArgs = combined
		default:
			return fmt.Errorf("flag --transport is not supported for command %q", subcmd)
		}
	}

	switch subcmd {
	case "config":
		return RunConfig(subArgs)
	case "server":
		return RunServerCmd(ctx, subArgs)
	case "expose":
		if _, err := requireConfigured(); err != nil {
			return err
		}
		return RunExpose(ctx, subArgs)
	case "use":
		if _, err := requireConfigured(); err != nil {
			return err
		}
		return RunUse(ctx, subArgs)
	case "status":
		if _, err := requireConfigured(); err != nil {
			return err
		}
		return RunStatus(ctx, subArgs)
	default:
		return fmt.Errorf("unknown command %q (run `morphtun help` for usage)", subcmd)
	}
}

func requireConfigured() (*Config, error) {
	cfg, err := LoadConfig()
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(cfg.Server) == "" {
		return nil, fmt.Errorf("%w: server is not configured; run `morphtun config --server <domain:port> --token <TOKEN>` first", ErrConfigMissing)
	}
	return cfg, nil
}

// --- Subcommands ---

func RunConfig(args []string) error {
	flags, pos, err := parseFlags(args, map[string]bool{
		"server": true,
		"token":  true,
		"help":   false,
	})
	if err != nil {
		return err
	}
	if flags["help"] == "true" {
		return printSubcommandUsage(os.Stdout, "config")
	}
	if len(pos) > 0 {
		return fmt.Errorf("unexpected arguments for config: %s", strings.Join(pos, " "))
	}

	serverVal, hasServer := flags["server"]
	tokenVal, hasToken := flags["token"]
	cfg, err := ConfigureServer(serverVal, tokenVal, hasServer, hasToken)
	if err != nil {
		return err
	}

	dir, _ := ConfigDir()
	fmt.Printf("Saved config to %s\n", dir)
	fmt.Printf("  server: %s\n", cfg.Server)
	if strings.TrimSpace(cfg.Token) != "" {
		fmt.Println("  token:  (configured)")
	} else {
		fmt.Println("  token:  (not set — `morphtun expose` will prompt on first run)")
	}
	return nil
}

func RunServerCmd(ctx context.Context, args []string) error {
	flags, pos, err := parseFlags(args, map[string]bool{
		"port":  true,
		"token": true,
		"cert":  true,
		"key":   true,
		"help":  false,
	})
	if err != nil {
		return err
	}
	if flags["help"] == "true" {
		return printSubcommandUsage(os.Stdout, "server")
	}
	if len(pos) > 0 {
		return fmt.Errorf("unexpected arguments for server: %s", strings.Join(pos, " "))
	}

	opts := ServerOptions{
		Port:     flags["port"],
		Token:    flags["token"],
		CertFile: flags["cert"],
		KeyFile:  flags["key"],
	}
	return RunServer(ctx, opts)
}

// --- Flag Parsing & Help ---

func parseFlags(args []string, valueFlags map[string]bool) (map[string]string, []string, error) {
	flags := make(map[string]string)
	var pos []string

	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		if strings.HasPrefix(arg, "--") && len(arg) > 2 {
			raw := arg[2:]
			name := raw
			val := ""
			hasEq := false
			if idx := strings.IndexByte(raw, '='); idx >= 0 {
				name = raw[:idx]
				val = raw[idx+1:]
				hasEq = true
			}
			if name == "" {
				return nil, nil, fmt.Errorf("unknown flag: %s", arg)
			}
			takesVal, known := valueFlags[name]
			if !known {
				return nil, nil, fmt.Errorf("unknown flag: --%s", name)
			}
			if !takesVal {
				if hasEq {
					switch strings.ToLower(val) {
					case "true", "1", "false", "0":
						flags[name] = strings.ToLower(val)
					default:
						return nil, nil, fmt.Errorf("flag --%s does not take a value", name)
					}
				} else {
					flags[name] = "true"
				}
				continue
			}
			if hasEq {
				flags[name] = val
				continue
			}
			if i+1 >= len(args) {
				return nil, nil, fmt.Errorf("flag --%s requires a value", name)
			}
			i++
			flags[name] = args[i]
			continue
		}
		if strings.HasPrefix(arg, "-") && len(arg) > 1 {
			name := arg[1:]
			if name == "h" && valueFlags != nil {
				if takesVal, known := valueFlags["help"]; known && !takesVal {
					flags["help"] = "true"
					continue
				}
			}
			takesVal, known := valueFlags[name]
			if !known {
				return nil, nil, fmt.Errorf("unknown flag: %s", arg)
			}
			if !takesVal {
				flags[name] = "true"
				continue
			}
			if i+1 >= len(args) {
				return nil, nil, fmt.Errorf("flag %s requires a value", arg)
			}
			i++
			flags[name] = args[i]
			continue
		}
		pos = append(pos, arg)
	}

	return flags, pos, nil
}

func hasHelpFlag(args []string) bool {
	for _, arg := range args {
		if arg == "--" {
			return false
		}
		if arg == "-h" || arg == "--help" {
			return true
		}
	}
	return false
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "morphtun — private TCP/UDP tunnel over HTTP/WebSocket (v0.1.0)")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Usage:")
	fmt.Fprintln(w, "  morphtun <command> [options]")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Commands:")
	fmt.Fprintln(w, "  config     Save server address and token (~/.morphtun/config.json)")
	fmt.Fprintln(w, "  server     Run the public relay server")
	fmt.Fprintln(w, "  expose     Expose a local TCP/UDP service through the server")
	fmt.Fprintln(w, "  use        Bind a local TCP/UDP port to use an exposed service")
	fmt.Fprintln(w, "  status     Show server transport, online exposed services, and local use sessions")
	fmt.Fprintln(w, "  help       Show help for morphtun or a subcommand")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Options (for expose, use, status):")
	fmt.Fprintln(w, "  --transport <tcp|udp|ws(s)|wss|ws|http(s)|https|http>  Override transport auto-detection")
}

func printSubcommandUsage(w io.Writer, cmd string) error {
	switch cmd {
	case "config":
		fmt.Fprintln(w, "Usage: morphtun config --server <domain:port> [--token <TOKEN>]")
		fmt.Fprintln(w, "Save server address and optional token to ~/.morphtun/config.json.")
	case "server":
		fmt.Fprintln(w, "Usage: morphtun server [--token <TOKEN>] [--port <port>] [--cert <file>] [--key <file>]")
		fmt.Fprintln(w, "Start the public morphtun relay server on one port.")
		fmt.Fprintln(w, "Port order: --port -> SERVER_PORT -> PORT -> 8080.")
	case "expose":
		fmt.Fprintln(w, "Usage: morphtun expose [--udp] [--transport <mode>] [name] <host:port|:port>")
		fmt.Fprintln(w, "Expose a local TCP or UDP service through the configured server.")
	case "use":
		fmt.Fprintln(w, "Usage: morphtun use [--transport <mode>] [name] [port]")
		fmt.Fprintln(w, "Listen on 127.0.0.1:<port> and forward TCP/UDP traffic to an exposed service.")
	case "status":
		fmt.Fprintln(w, "Usage: morphtun status [--transport <mode>]")
		fmt.Fprintln(w, "Show server transport cache, online exposed services, and local use sessions.")
	case "help":
		printUsage(w)
	default:
		return fmt.Errorf("unknown command %q", cmd)
	}
	return nil
}

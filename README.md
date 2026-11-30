# morphtun

A private TCP/UDP reverse tunnel written in Go — single binary, single public port, token-authenticated.

## Features

- **Single binary** — runs as `server`, `expose`, `use`, or `status`.
- **Single port** — serves raw TCP, TLS (`wss`/`https`), and plain (`ws`/`http`) traffic on the same public TCP port via protocol peek.
- **NAT traversal** — `expose` dials out to the relay server; no inbound port forwarding needed.
- **Private by default** — token authentication required on every tunnel and status request.
- **Auto transport detection** — probes and caches the best available transport per server.
- **Configure once** — save server credentials once with `morphtun config`, then share or connect repeatedly.

## Install

### Binaries

Download from [Releases](https://github.com/maiquocthinh/morphtun/releases), or install on Linux with:

```sh
curl -fsSL https://raw.githubusercontent.com/maiquocthinh/morphtun/master/install.sh | sh
```

### Source

```sh
go build -o morphtun .
```

## Usage

### Quick Start

1. **Start the relay server** on a public host (omit `--token` to auto-generate one):

```sh
morphtun server --port 33333 --token <TOKEN>
```

2. **Expose a local service** from behind NAT (e.g., SSH; pass `--udp` for UDP):

```sh
morphtun config --server <host>:<port> --token <TOKEN>
morphtun expose localhost:22
# morphtun expose --udp localhost:5353
```

3. **Use the service** from another machine:

```sh
morphtun config --server <host>:<port> --token <TOKEN>
morphtun use 2222
```

Connect with `ssh -p 2222 user@127.0.0.1` (omit `[name]` on `expose` to auto-generate a unique name like `swift-fox`; pass `[name]` and/or `[port]` on `use`, or omit `[port]` to bind the service's original port).

### CLI Reference

```plain
$ morphtun --help
morphtun — private TCP/UDP tunnel over HTTP/WebSocket (v0.1.0)

Usage:
  morphtun <command> [options]

Commands:
  config     Save server address and token (~/.morphtun/config.json)
  server     Run the public relay server
  expose     Expose a local TCP/UDP service through the server
  use        Bind a local TCP/UDP port to use an exposed service
  status     Show server transport, online exposed services, and local use sessions
  help       Show help for morphtun or a subcommand

Options (for expose, use, status):
  --transport <tcp|udp|ws(s)|wss|ws|http(s)|https|http>  Override transport auto-detection
```

Subcommands:

```plain
morphtun config    --server <domain:port> [--token <TOKEN>]
morphtun server    [--token <TOKEN>] [--port <port>] [--cert <file>] [--key <file>]
morphtun expose    [--udp] [--transport <mode>] [name] <host:port|:port>
morphtun use       [--transport <mode>] [name] [port]
morphtun status    [--transport <mode>]
```

- `server`: port order `--port` -> `SERVER_PORT` -> `PORT` -> `8080`; auto-generates a token and in-memory self-signed cert when omitted.
- `expose`: omits `[name]` to auto-generate a unique `<adj>-<noun>` name; prints ready-to-share `config` and `use <name>` commands.
- `use`: `[name]` connects directly; `[port]` auto-selects when unique or errors if multiple online services share that source port (requiring `morphtun use <name> <port>`).

Run `morphtun help <command>` for subcommand-specific options.

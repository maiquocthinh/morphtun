package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// --- Types & Errors ---

var (
	ErrConfigMissing = errors.New("config not found")
	ErrTokenMissing  = errors.New("token is required")
	ErrNonTTYInput   = errors.New("interactive input required on non-TTY")
)

type Config struct {
	Server         string            `json:"server"`
	Token          string            `json:"token,omitempty"`
	Transport      map[string]string `json:"transport,omitempty"`
	LastUseService string            `json:"last_use_service,omitempty"`
}

type UseSession struct {
	Service string      `json:"service"`
	Kind    ServiceKind `json:"kind,omitempty"`
	Listen  string      `json:"listen"`
	Server  string      `json:"server"`
	PID     int         `json:"pid"`
}

var cfgMu sync.Mutex

// --- Config Persistence ---

func ConfigDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	return filepath.Join(home, ".morphtun"), nil
}

func configFilePath() (string, error) {
	dir, err := ConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "config.json"), nil
}

func LoadConfig() (*Config, error) {
	cfgMu.Lock()
	defer cfgMu.Unlock()
	return loadConfigLocked()
}

func loadConfigLocked() (*Config, error) {
	path, err := configFilePath()
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("%w: run `morphtun config --server <domain:port> --token <TOKEN>` first", ErrConfigMissing)
		}
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	return &cfg, nil
}

func SaveConfig(cfg *Config) error {
	if cfg == nil {
		return errors.New("config is nil")
	}
	cfgMu.Lock()
	defer cfgMu.Unlock()
	return saveConfigLocked(cfg)
}

func saveConfigLocked(cfg *Config) error {
	dir, err := ConfigDir()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create config directory %s: %w", dir, err)
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	data = append(data, '\n')
	path := filepath.Join(dir, "config.json")
	return writeFileAtomic(dir, path, data, 0o600)
}

func writeFileAtomic(dir, targetPath string, data []byte, perm os.FileMode) error {
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := os.Rename(tmpName, targetPath); err != nil {
		return fmt.Errorf("rename %s to %s: %w", tmpName, targetPath, err)
	}
	cleanup = false
	return nil
}

// --- Transport Cache & Server Selection ---

func GetCachedTransport(cfg *Config, kind ServiceKind) string {
	if cfg == nil {
		return ""
	}
	kind = normalizeKind(kind)
	cfgMu.Lock()
	defer cfgMu.Unlock()
	if cfg.Transport == nil {
		return ""
	}
	return cfg.Transport[string(kind)]
}

func SetCachedTransport(cfg *Config, kind ServiceKind, id string) error {
	if cfg == nil {
		return errors.New("config is nil")
	}
	kind = normalizeKind(kind)
	cfgMu.Lock()
	defer cfgMu.Unlock()
	if cfg.Transport == nil {
		cfg.Transport = make(map[string]string)
	}
	cfg.Transport[string(kind)] = id
	return saveConfigLocked(cfg)
}

func ClearCachedTransportIfMatch(cfg *Config, kind ServiceKind, expectedID string) (bool, error) {
	if cfg == nil {
		return false, errors.New("config is nil")
	}
	kind = normalizeKind(kind)
	cfgMu.Lock()
	defer cfgMu.Unlock()
	if cfg.Transport == nil {
		return false, nil
	}
	cur, ok := cfg.Transport[string(kind)]
	if !ok {
		return false, nil
	}
	if expectedID != "" && cur != expectedID {
		return false, nil
	}
	delete(cfg.Transport, string(kind))
	if len(cfg.Transport) == 0 {
		cfg.Transport = nil
	}
	if err := saveConfigLocked(cfg); err != nil {
		return false, err
	}
	return true, nil
}

func UpdateLastUseService(cfg *Config, service string) error {
	if cfg == nil {
		return errors.New("config is nil")
	}
	cfgMu.Lock()
	defer cfgMu.Unlock()
	cfg.LastUseService = service
	return saveConfigLocked(cfg)
}

func ConfigureServer(server, token string, hasServer, hasToken bool) (*Config, error) {
	if !hasServer && !hasToken {
		return nil, errors.New("usage: morphtun config --server <domain:port> [--token <TOKEN>]")
	}

	var normalizedServer string
	if hasServer {
		var err error
		normalizedServer, err = parseServerAddr(server)
		if err != nil {
			return nil, fmt.Errorf("invalid --server: %w", err)
		}
	}

	cfgMu.Lock()
	defer cfgMu.Unlock()

	cfg, err := loadConfigLocked()
	if err != nil {
		if !errors.Is(err, ErrConfigMissing) {
			return nil, err
		}
		if !hasServer {
			return nil, fmt.Errorf("%w: --server is required when creating initial config", ErrConfigMissing)
		}
		cfg = &Config{}
	}

	if hasServer && normalizedServer != cfg.Server {
		cfg.Server = normalizedServer
		cfg.Transport = nil
		cfg.LastUseService = ""
		if !hasToken {
			cfg.Token = ""
		}
	}
	if hasToken {
		cfg.Token = token
	}

	if err := saveConfigLocked(cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}

// --- Use Runtime Sessions ---

func WriteUseSession(sess UseSession) (string, error) {
	if sess.PID <= 0 {
		return "", fmt.Errorf("invalid pid %d", sess.PID)
	}
	dir, err := ConfigDir()
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("create config directory %s: %w", dir, err)
	}
	data, err := json.MarshalIndent(sess, "", "  ")
	if err != nil {
		return "", fmt.Errorf("marshal use session: %w", err)
	}
	data = append(data, '\n')
	path := filepath.Join(dir, fmt.Sprintf("use-%d.json", sess.PID))
	if err := writeFileAtomic(dir, path, data, 0o600); err != nil {
		return "", err
	}
	return path, nil
}

func RemoveUseSession(pid int) error {
	if pid <= 0 {
		return nil
	}
	dir, err := ConfigDir()
	if err != nil {
		return err
	}
	path := filepath.Join(dir, fmt.Sprintf("use-%d.json", pid))
	err = os.Remove(path)
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

func ListActiveUseSessions() ([]UseSession, error) {
	dir, err := ConfigDir()
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("read config dir %s: %w", dir, err)
	}

	var active []UseSession
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if !strings.HasPrefix(name, "use-") || !strings.HasSuffix(name, ".json") {
			continue
		}
		fullPath := filepath.Join(dir, name)
		raw, err := os.ReadFile(fullPath)
		if err != nil {
			continue
		}
		var sess UseSession
		if err := json.Unmarshal(raw, &sess); err != nil {
			continue
		}
		if !isProcessAlive(sess.PID) {
			_ = os.Remove(fullPath)
			continue
		}
		active = append(active, sess)
	}
	sort.Slice(active, func(i, j int) bool {
		return active[i].PID < active[j].PID
	})
	return active, nil
}

// --- TTY & Input Validation ---

func IsTTY() bool {
	return isFileTerminal(os.Stdin)
}

func PromptLine(prompt string) (string, error) {
	if prompt != "" {
		_, _ = fmt.Fprint(os.Stderr, prompt)
	}
	reader := bufio.NewReader(os.Stdin)
	line, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	trimmed := strings.TrimSpace(line)
	if errors.Is(err, io.EOF) && trimmed == "" {
		return "", io.EOF
	}
	return trimmed, nil
}

func parsePortInt(s string) (int, error) {
	if s == "" {
		return 0, errors.New("port is empty")
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, fmt.Errorf("invalid port %q", s)
		}
	}
	port, err := strconv.Atoi(s)
	if err != nil || port < 1 || port > 65535 {
		return 0, fmt.Errorf("port %q out of range (1..65535)", s)
	}
	return port, nil
}

func parseServerAddr(s string) (string, error) {
	if s == "" {
		return "", errors.New("server address is empty")
	}
	if strings.ContainsAny(s, " \t\r\n") {
		return "", errors.New("server address must not contain whitespace")
	}
	if strings.Contains(s, "://") {
		return "", errors.New("server address must not include a URL scheme (use host:port)")
	}
	if strings.ContainsAny(s, "/?#@") {
		return "", errors.New("server address must be host:port without path, query, fragment, or userinfo")
	}
	host, portStr, err := net.SplitHostPort(s)
	if err != nil {
		return "", fmt.Errorf("expected host:port: %w", err)
	}
	if host == "" {
		return "", errors.New("server host is empty")
	}
	port, err := parsePortInt(portStr)
	if err != nil {
		return "", err
	}
	return net.JoinHostPort(host, strconv.Itoa(port)), nil
}

func parseLocalTarget(s string) (dialAddr string, sourcePort int, err error) {
	if s == "" {
		return "", 0, errors.New("target address is empty")
	}
	if strings.ContainsAny(s, " \t\r\n") {
		return "", 0, errors.New("target address must not contain whitespace")
	}
	if strings.Contains(s, "://") {
		return "", 0, errors.New("target address must not include a URL scheme (use host:port)")
	}
	if strings.ContainsAny(s, "/?#@") {
		return "", 0, errors.New("target address must be host:port without path, query, fragment, or userinfo")
	}
	host, portStr, err := net.SplitHostPort(s)
	if err != nil {
		return "", 0, fmt.Errorf("expected host:port or :port: %w", err)
	}
	if host == "" {
		host = "127.0.0.1"
	}
	port, err := parsePortInt(portStr)
	if err != nil {
		return "", 0, err
	}
	return net.JoinHostPort(host, strconv.Itoa(port)), port, nil
}

func validateServiceName(s string) error {
	if len(s) < 1 || len(s) > 64 {
		return fmt.Errorf("service name %q must be 1..64 characters", s)
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if !isAlphaNum && c != '.' && c != '_' && c != '-' {
			return fmt.Errorf("service name %q contains invalid character %q (allowed: a-zA-Z0-9._-)", s, c)
		}
	}
	return nil
}

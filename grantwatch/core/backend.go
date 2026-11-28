package core

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Backend persists state between runs. Vercel functions keep nothing on disk
// between invocations, so there the state lives in Redis.
type Backend interface {
	Name() string
	LoadState(ctx context.Context) ([]byte, error) // nil, nil when there is none yet
	SaveState(ctx context.Context, data []byte) error
	AppendFindings(ctx context.Context, fs []Finding) error
	RecentFindings(ctx context.Context, n int) ([]Finding, error) // newest first
	TryLock(ctx context.Context, ttl time.Duration) (unlock func(), ok bool, err error)
}

// BackendFromEnv uses Upstash Redis when its credentials are present
// (the Vercel integration sets them), otherwise local files.
func BackendFromEnv(cfg *Config) Backend {
	if r := RedisBackendFromEnv(); r != nil {
		return r
	}
	return &FileBackend{StatePath: cfg.StateFile, FindingsPath: cfg.FindingsFile}
}

// ---------------------------------------------------------------- files

type FileBackend struct {
	StatePath, FindingsPath string
	mu                      sync.Mutex
}

func (b *FileBackend) Name() string { return "files (" + b.StatePath + ")" }

func (b *FileBackend) LoadState(context.Context) ([]byte, error) {
	raw, err := os.ReadFile(b.StatePath)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return raw, err
}

func (b *FileBackend) SaveState(_ context.Context, data []byte) error {
	tmp := b.StatePath + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, b.StatePath) // atomic: a crash never leaves a half-written file
}

func (b *FileBackend) AppendFindings(_ context.Context, fs []Finding) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	f, err := os.OpenFile(b.FindingsPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	enc.SetEscapeHTML(false)
	for _, fd := range fs {
		if err := enc.Encode(fd); err != nil {
			return err
		}
	}
	return nil
}

func (b *FileBackend) RecentFindings(_ context.Context, n int) ([]Finding, error) {
	f, err := os.Open(b.FindingsPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var all []Finding
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	for sc.Scan() {
		var fd Finding
		if json.Unmarshal(sc.Bytes(), &fd) == nil {
			all = append(all, fd)
		}
	}
	out := make([]Finding, 0, n)
	for i := len(all) - 1; i >= 0 && len(out) < n; i-- {
		out = append(out, all[i])
	}
	return out, sc.Err()
}

func (b *FileBackend) TryLock(context.Context, time.Duration) (func(), bool, error) {
	return func() {}, true, nil // one process owns the files
}

// ---------------------------------------------------------------- Upstash Redis (REST)

// RedisBackend talks to Upstash's REST API with plain HTTP, so it needs no
// Redis client library.
type RedisBackend struct {
	url, token, prefix string
	client             *http.Client
}

const keepFindings = 500

func RedisBackendFromEnv() *RedisBackend {
	u := firstEnv("UPSTASH_REDIS_REST_URL", "KV_REST_API_URL")
	t := firstEnv("UPSTASH_REDIS_REST_TOKEN", "KV_REST_API_TOKEN")
	if u == "" || t == "" {
		return nil
	}
	return NewRedisBackend(u, t)
}

func NewRedisBackend(url, token string) *RedisBackend {
	return &RedisBackend{
		url: strings.TrimRight(url, "/"), token: token, prefix: "grantwatch:",
		client: &http.Client{Timeout: 10 * time.Second},
	}
}

func (r *RedisBackend) Name() string { return "upstash redis" }

func (r *RedisBackend) cmd(ctx context.Context, args ...string) (json.RawMessage, error) {
	body, _ := json.Marshal(args)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+r.token)
	resp, err := r.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("redis %s: %w", args[0], err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	var out struct {
		Result json.RawMessage `json:"result"`
		Error  string          `json:"error"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("redis %s: HTTP %d: unreadable reply", args[0], resp.StatusCode)
	}
	if out.Error != "" {
		return nil, fmt.Errorf("redis %s: %s", args[0], out.Error)
	}
	return out.Result, nil
}

func (r *RedisBackend) LoadState(ctx context.Context) ([]byte, error) {
	res, err := r.cmd(ctx, "GET", r.prefix+"state")
	if err != nil || string(res) == "null" || len(res) == 0 {
		return nil, err
	}
	var s string
	if err := json.Unmarshal(res, &s); err != nil {
		return nil, err
	}
	return []byte(s), nil
}

func (r *RedisBackend) SaveState(ctx context.Context, data []byte) error {
	_, err := r.cmd(ctx, "SET", r.prefix+"state", string(data))
	return err
}

func (r *RedisBackend) AppendFindings(ctx context.Context, fs []Finding) error {
	if len(fs) == 0 {
		return nil
	}
	args := []string{"LPUSH", r.prefix + "findings"}
	for _, f := range fs { // pushed in order, so the newest ends up first
		b, _ := json.Marshal(f)
		args = append(args, string(b))
	}
	if _, err := r.cmd(ctx, args...); err != nil {
		return err
	}
	_, err := r.cmd(ctx, "LTRIM", r.prefix+"findings", "0", strconv.Itoa(keepFindings-1))
	return err
}

func (r *RedisBackend) RecentFindings(ctx context.Context, n int) ([]Finding, error) {
	res, err := r.cmd(ctx, "LRANGE", r.prefix+"findings", "0", strconv.Itoa(n-1))
	if err != nil {
		return nil, err
	}
	var items []string
	if err := json.Unmarshal(res, &items); err != nil {
		return nil, err
	}
	out := make([]Finding, 0, len(items))
	for _, s := range items {
		var f Finding
		if json.Unmarshal([]byte(s), &f) == nil {
			out = append(out, f)
		}
	}
	return out, nil
}

// TryLock stops two runs from overlapping (say, a scheduled run and a manual
// one) and overwriting each other's state.
func (r *RedisBackend) TryLock(ctx context.Context, ttl time.Duration) (func(), bool, error) {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	token := hex.EncodeToString(b)
	key := r.prefix + "lock"
	res, err := r.cmd(ctx, "SET", key, token, "NX", "PX", strconv.FormatInt(ttl.Milliseconds(), 10))
	if err != nil {
		return nil, false, err
	}
	if string(res) == "null" {
		return nil, false, nil
	}
	unlock := func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		const script = `if redis.call("get", KEYS[1]) == ARGV[1] then return redis.call("del", KEYS[1]) else return 0 end`
		_, _ = r.cmd(ctx, "EVAL", script, "1", key, token)
	}
	return unlock, true, nil
}

func firstEnv(names ...string) string {
	for _, n := range names {
		if v := strings.TrimSpace(os.Getenv(n)); v != "" {
			return v
		}
	}
	return ""
}

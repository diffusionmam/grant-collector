package core

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// Server holds what the HTTP endpoints need. Vercel builds one per request
// via NewServerFromEnv; the CLI's -serve mode builds one at start-up.
type Server struct {
	Config  *Config
	Backend Backend
	Logger  *slog.Logger
}

// defaultRunBudget keeps a run inside a 300-second function limit with time
// left over to send alerts and save state. If the deployment's limit is lower
// (check with `vercel inspect <url> --json`), set GRANTWATCH_RUN_BUDGET to
// about 25 seconds less than that limit.
const defaultRunBudget = 230 * time.Second

// runBudget returns GRANTWATCH_RUN_BUDGET when it is a duration of at least
// 10s, and the default otherwise.
func runBudget(log *slog.Logger) time.Duration {
	v := strings.TrimSpace(os.Getenv("GRANTWATCH_RUN_BUDGET"))
	if v == "" {
		return defaultRunBudget
	}
	d, err := time.ParseDuration(v)
	if err != nil || d < 10*time.Second {
		log.Warn("ignoring GRANTWATCH_RUN_BUDGET: want a duration of at least 10s, such as 35s", "value", v)
		return defaultRunBudget
	}
	return d
}

func NewServerFromEnv() (*Server, error) {
	cfg, err := LoadConfig("")
	if err != nil {
		return nil, err
	}
	backend := BackendFromEnv(cfg)
	if _, isFile := backend.(*FileBackend); isFile && os.Getenv("VERCEL") != "" {
		return nil, errors.New("no storage configured: connect Upstash Redis to this Vercel project (Storage tab), then redeploy")
	}
	return &Server{Config: cfg, Backend: backend, Logger: slog.New(slog.NewTextHandler(os.Stderr, nil))}, nil
}

// Package-level handlers for the Vercel functions in /api.
func CronHandler(w http.ResponseWriter, r *http.Request)   { withServer(w, (*Server).Cron, r) }
func StatusHandler(w http.ResponseWriter, r *http.Request) { withServer(w, (*Server).Status, r) }
func SlackHandler(w http.ResponseWriter, r *http.Request)  { withServer(w, (*Server).Slack, r) }

func withServer(w http.ResponseWriter, h func(*Server, http.ResponseWriter, *http.Request), r *http.Request) {
	s, err := NewServerFromEnv()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	h(s, w, r)
}

// Cron runs one monitoring pass. Vercel Cron and the GitHub Actions workflow
// both call it with "Authorization: Bearer $CRON_SECRET".
func (s *Server) Cron(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(w, r) {
		return
	}
	// Not r.Context(): a scheduler that hangs up early must not abort the run.
	budget := runBudget(s.Logger)
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()

	unlock, ok, err := s.Backend.TryLock(ctx, budget+time.Minute)
	if err != nil {
		http.Error(w, "lock: "+err.Error(), http.StatusInternalServerError)
		return
	}
	if !ok {
		writeJSON(w, http.StatusConflict, map[string]string{"status": "skipped", "reason": "another run is in progress"})
		return
	}
	defer unlock()

	store, err := OpenStore(ctx, s.Backend)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	started := time.Now()
	reports := Run(ctx, s.Config, store, s.Backend, RunOptions{Once: true, Logger: s.Logger})
	writeJSON(w, http.StatusOK, map[string]any{
		"started_at": started.In(ist).Format(time.RFC3339), "took_ms": time.Since(started).Milliseconds(),
		"region": os.Getenv("VERCEL_REGION"), "sources": reports,
	})
}

// statusReport is what /api/status returns: a readable summary for people,
// in the order they read it, with times in IST.
type statusReport struct {
	Region     string         `json:"region"`
	Storage    string         `json:"storage"`
	ReportTime string         `json:"report_time"`
	Sources    []statusSource `json:"sources"`
	Latest     *[]statusDoc   `json:"latest,omitempty"` // present when ?latest=N was asked for
	LatestNote string         `json:"latest_note,omitempty"`
	Diagnosis  []DiagResult   `json:"diagnosis,omitempty"`
	RawState   any            `json:"raw_state,omitempty"`
}

type statusSource struct {
	Source       string `json:"source"`
	Ministry     string `json:"ministry"`
	Page         string `json:"page"`
	Status       string `json:"status"` // ok, failing, blocked by robots.txt, or not checked yet
	LastChecked  string `json:"last_checked,omitempty"`
	LastOK       string `json:"last_ok,omitempty"`
	FailedChecks int    `json:"failed_checks,omitempty"`
	Error        string `json:"error,omitempty"`
}

type statusDoc struct {
	Title       string `json:"title"`
	Description string `json:"description,omitempty"` // the one-liner read from the document
	Details     string `json:"details,omitempty"`     // amounts and grantees, when Claude analysed it
	Ministry    string `json:"ministry"`
	Source      string `json:"source"`
	Link        string `json:"link"`
	Published   string `json:"published,omitempty"`
	Found       string `json:"found"`
}

// Status reports the health of every configured source. With ?latest=N (at
// most 50) it also lists the N most recently found documents, as /grants
// does, so the deployment can be checked without Slack. ?diagnose=1 adds a
// live test of every source from this region, and ?raw=1 the stored state.
func (s *Server) Status(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(w, r) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 100*time.Second)
	defer cancel()
	store, err := OpenStore(ctx, s.Backend)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	q := r.URL.Query()
	snap := store.Snapshot()
	rep := statusReport{Region: os.Getenv("VERCEL_REGION"), Storage: s.Backend.Name(), ReportTime: istTime(time.Now())}

	for _, src := range s.Config.Sources {
		st, ok := snap[src.Name]
		row := statusSource{Source: src.Name, Ministry: src.Ministry, Page: src.URL,
			LastChecked: istTime(st.LastCheck), LastOK: istTime(st.LastSuccess), FailedChecks: st.ConsecutiveFailures}
		switch {
		case !ok || st.LastCheck.IsZero():
			row.Status = "not checked yet"
		case !st.RobotsChecked.IsZero() && !st.RobotsAllowed:
			row.Status, row.Error = "blocked by robots.txt", st.RobotsNote
		case st.ConsecutiveFailures > 0:
			row.Status, row.Error = "failing", st.LastError
		default:
			row.Status = "ok"
		}
		rep.Sources = append(rep.Sources, row)
	}

	if v := q.Get("latest"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			n = 5
		}
		docs := []statusDoc{}
		fs, err := s.latestGrants(ctx, min(n, 50))
		if err != nil {
			rep.LatestNote = "Couldn't read findings: " + err.Error()
		}
		for _, f := range fs {
			d := statusDoc{Title: f.Title, Description: f.oneLiner(), Ministry: f.Ministry, Source: f.Source,
				Link: f.URL, Published: istDate(f.Date), Found: istTime(f.FoundAt)}
			if f.Analysis != nil {
				d.Details = analysisLine(f.Analysis)
			}
			docs = append(docs, d)
		}
		if len(docs) == 0 && err == nil {
			rep.LatestNote = "No new documents yet. The first run only records what is already published; documents appear here, and in Slack, from the next new one."
		}
		rep.Latest = &docs
	}
	if q.Get("diagnose") != "" {
		rep.Diagnosis = Diagnose(ctx, s.Config)
	}
	if q.Get("raw") != "" {
		rep.RawState = snap
	}
	writeJSON(w, http.StatusOK, rep)
}

// istTime formats t for people in India, or returns "" for the zero time.
func istTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.In(ist).Format("02 Jan 2006, 03:04 PM IST")
}

// istDate converts a feed's publication date (RSS uses RFC 1123) to IST,
// and returns any other text unchanged.
func istDate(s string) string {
	s = strings.TrimSpace(s)
	for _, layout := range []string{time.RFC1123Z, time.RFC1123, "Mon, 2 Jan 2006 15:04:05 -0700", "Mon, 2 Jan 2006 15:04:05 MST", time.RFC3339} {
		if t, err := time.Parse(layout, s); err == nil {
			return istTime(t)
		}
	}
	return s
}

func (s *Server) authorized(w http.ResponseWriter, r *http.Request) bool {
	secret := os.Getenv("CRON_SECRET")
	if secret == "" {
		http.Error(w, "CRON_SECRET is not set; add it to the environment variables", http.StatusInternalServerError)
		return false
	}
	got := r.Header.Get("Authorization")
	if subtle.ConstantTimeCompare([]byte(got), []byte("Bearer "+secret)) != 1 {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return false
	}
	return true
}

// ---------------------------------------------------------------- Slack

const slackHelp = "*/grants* — latest grant releases found\n" +
	"*/grants latest 10* — the last 10 (max 20)\n" +
	"*/grants status* — health of each monitored ministry page\n" +
	"New releases are also posted to this channel automatically, within an hour of publication."

// Slack answers the /grants slash command. Slack needs a reply within 3
// seconds, so this only reads stored data and never fetches ministry sites.
func (s *Server) Slack(w http.ResponseWriter, r *http.Request) {
	secret := os.Getenv("SLACK_SIGNING_SECRET")
	if secret == "" {
		http.Error(w, "SLACK_SIGNING_SECRET is not set", http.StatusInternalServerError)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if !VerifySlackSignature(secret, r.Header.Get("X-Slack-Request-Timestamp"), r.Header.Get("X-Slack-Signature"), body, time.Now()) {
		http.Error(w, "invalid signature", http.StatusUnauthorized)
		return
	}
	form, err := url.ParseQuery(string(body))
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if form.Get("ssl_check") == "1" {
		w.WriteHeader(http.StatusOK)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 2500*time.Millisecond)
	defer cancel()
	args := strings.Fields(strings.ToLower(form.Get("text")))
	sub := ""
	if len(args) > 0 {
		sub = args[0]
	}
	var reply string
	switch sub {
	case "", "latest":
		n := 5
		if len(args) > 1 {
			if v, err := strconv.Atoi(args[1]); err == nil && v > 0 {
				n = min(v, 20)
			}
		}
		reply = s.slackLatest(ctx, n)
	case "status":
		reply = s.slackStatus(ctx)
	default:
		reply = slackHelp
	}
	writeJSON(w, http.StatusOK, map[string]string{"response_type": "ephemeral", "text": reply})
}

// VerifySlackSignature implements Slack's v0 request signing.
func VerifySlackSignature(secret, ts, sig string, body []byte, now time.Time) bool {
	t, err := strconv.ParseInt(ts, 10, 64)
	if err != nil {
		return false
	}
	if d := now.Unix() - t; d > 300 || d < -300 { // reject replays
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte("v0:" + ts + ":"))
	mac.Write(body)
	expected := "v0=" + hex.EncodeToString(mac.Sum(nil))
	return hmac.Equal([]byte(expected), []byte(sig))
}

// latestGrants returns up to n of the most recently found documents, newest
// first. Both /grants and /api/status?latest=N read from here.
func (s *Server) latestGrants(ctx context.Context, n int) ([]Finding, error) {
	fs, err := s.Backend.RecentFindings(ctx, n*3) // health alerts are filtered out below
	if err != nil {
		return nil, err
	}
	out := make([]Finding, 0, n)
	for _, f := range fs {
		if f.Kind == "grant" && len(out) < n {
			out = append(out, f)
		}
	}
	return out, nil
}

func (s *Server) slackLatest(ctx context.Context, n int) string {
	fs, err := s.latestGrants(ctx, n)
	if err != nil {
		return "Couldn't read findings: " + err.Error()
	}
	var b strings.Builder
	shown := len(fs)
	for _, f := range fs {
		fmt.Fprintf(&b, "• *<%s|%s>*\n   _%s · found %s_\n", f.URL, slackEscape(f.Title),
			slackEscape(f.Ministry), f.FoundAt.In(ist).Format("02 Jan 2006, 15:04 IST"))
		if f.Analysis != nil {
			if line := analysisLine(f.Analysis); line != "" {
				fmt.Fprintf(&b, "   %s\n", slackEscape(line))
			}
		}
		if s := f.oneLiner(); s != "" {
			fmt.Fprintf(&b, "   %s\n", slackEscape(s))
		}
	}
	if shown == 0 {
		return "No new grant releases recorded yet. The first run only records what is already published; alerts start with the next new document."
	}
	return b.String()
}

func (s *Server) slackStatus(ctx context.Context) string {
	store, err := OpenStore(ctx, s.Backend)
	if err != nil {
		return "Couldn't read status: " + err.Error()
	}
	snap := store.Snapshot()
	var b strings.Builder
	for _, src := range s.Config.Sources {
		st, ok := snap[src.Name]
		switch {
		case !ok || st.LastCheck.IsZero():
			fmt.Fprintf(&b, "⚪ *%s* — not checked yet\n", src.Name)
		case st.ConsecutiveFailures > 0:
			fmt.Fprintf(&b, "🔴 *%s* — %d failed check(s); last OK %s\n   %s\n", src.Name, st.ConsecutiveFailures,
				ago(st.LastSuccess), slackEscape(st.LastError))
		default:
			fmt.Fprintf(&b, "🟢 *%s* — OK, checked %s\n", src.Name, ago(st.LastCheck))
		}
	}
	return b.String()
}

func ago(t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	d := time.Since(t).Round(time.Minute)
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return fmt.Sprintf("%d min ago", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%.0f h ago", d.Hours())
	default:
		return t.In(ist).Format("02 Jan 2006")
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

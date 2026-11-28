package core

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log/slog"
	"math/rand"
	"net/http"
	"net/url"
	"time"
)

// Finding is what flows down the pipeline: watcher -> analyst -> notifier.
type Finding struct {
	Kind     string `json:"kind"` // "grant" or "health"
	Source   string `json:"source"`
	Ministry string `json:"ministry"`
	Title    string `json:"title"`
	URL      string `json:"url,omitempty"`
	Date     string `json:"date,omitempty"`
	// Description is a one-line summary read from the document itself: a web
	// page's own summary, or a PDF order's "Subject:" line.
	Description string    `json:"description,omitempty"`
	FoundAt     time.Time `json:"found_at"`
	Analysis    *Analysis `json:"analysis,omitempty"`

	insecureTLS bool // carried so the analyst fetches the document the same way
}

// SourceReport summarises one check, for logs and the /api/cron response.
type SourceReport struct {
	Source       string `json:"source"`
	Status       string `json:"status"` // ok, baseline, unchanged, not_modified, failed, aborted
	URL          string `json:"url,omitempty"`
	Links        int    `json:"links,omitempty"`
	New          int    `json:"new,omitempty"`
	GrantRelated int    `json:"grant_related,omitempty"`
	Error        string `json:"error,omitempty"`
	Millis       int64  `json:"ms"`
}

// unhealthyAfter consecutive failures (about 6 hours) raise one health alert.
// A monitor that silently stops seeing the page is the failure that matters most.
const unhealthyAfter = 6

const maxPageBytes = 10 << 20

const robotsRecheck = 24 * time.Hour

// Watcher is one agent. It owns a single source and nothing else.
type Watcher struct {
	src     Source
	cfg     *Config
	fetcher *Fetcher
	store   *Store
	out     chan<- Finding
	log     *slog.Logger
	now     func() time.Time

	// deferSave leaves saving to Run, which saves once the alerts are out
	// (single-pass runs only; see Run).
	deferSave bool
}

func (w *Watcher) Run(ctx context.Context, once bool, report func(SourceReport)) {
	if !once && !sleepCtx(ctx, randDur(w.cfg.Jitter.Duration)) { // stagger start-up
		return
	}
	for {
		report(w.Check(ctx))
		if once {
			return
		}
		j := w.cfg.Jitter.Duration
		if !sleepCtx(ctx, w.cfg.Interval.Duration+randDur(j)-j/2) {
			return
		}
	}
}

// Check performs one poll of the source.
func (w *Watcher) Check(ctx context.Context) (rep SourceReport) {
	start := time.Now()
	name := w.src.Name
	rep.Source = name
	defer func() {
		rep.Millis = time.Since(start).Milliseconds()
		level := slog.LevelInfo
		if rep.Status == "failed" {
			level = slog.LevelWarn
		}
		w.log.Log(ctx, level, "checked", "source", name, "status", rep.Status, "links", rep.Links,
			"new", rep.New, "grant_related", rep.GrantRelated, "error", rep.Error, "ms", rep.Millis)
	}()

	if ok, note := w.robotsOK(ctx); !ok {
		return w.fail(ctx, rep, note+" — not polling this page")
	}

	v := w.store.Validators(name)
	urls := append([]string{w.src.URL}, w.src.FallbackURLs...)
	var (
		resp    *Response
		used    int
		lastErr string
	)
	for i, u := range urls {
		o := getOpts{insecure: w.src.InsecureTLS, maxBytes: maxPageBytes, attempts: 1}
		if i == 0 {
			o.etag, o.lastMod, o.attempts = v.ETag, v.LastModified, 3
		}
		r, err := w.fetcher.fetch(ctx, u, o)
		if ctx.Err() != nil {
			rep.Status, rep.Error = "aborted", "time budget exhausted"
			return rep
		}
		switch {
		case err != nil:
			code, _ := classifyErr(err)
			lastErr = fmt.Sprintf("%s: %s", code, shortErr(err))
		case r.Status == http.StatusNotModified && i == 0:
			w.store.Touch(name, w.now(), "")
			w.save(ctx)
			rep.Status, rep.URL = "not_modified", u
			return rep
		case r.Status != http.StatusOK:
			code, _ := classifyResponse(r, -1)
			lastErr = fmt.Sprintf("%s: HTTP %d from %s", code, r.Status, hostOf(u))
		default:
			resp, used = r, i
		}
		if resp != nil {
			break
		}
	}
	if resp == nil {
		return w.fail(ctx, rep, lastErr)
	}
	rep.URL = urls[used]

	sum := sha256.Sum256(resp.Body)
	hash := hex.EncodeToString(sum[:])
	if v.Initialized && hash == v.BodyHash {
		w.store.Touch(name, w.now(), "")
		w.save(ctx)
		rep.Status = "unchanged"
		return rep
	}

	base, err := url.Parse(resp.FinalURL)
	if err != nil {
		return w.fail(ctx, rep, err.Error())
	}
	var items []Item
	if w.src.Kind == "rss" {
		if items, err = ParseRSS(resp.Body, base); err != nil {
			return w.fail(ctx, rep, "parse rss: "+err.Error())
		}
	} else {
		items = ExtractLinks(resp.Body, base, w.src.SameHostOnly)
	}
	if len(items) == 0 {
		code, _ := classifyResponse(resp, 0)
		why := "block page, captcha, or layout change"
		if code == "js_rendered" {
			why = "the page is built by JavaScript in the browser"
		}
		return w.fail(ctx, rep, code+": page had no links ("+why+")")
	}

	val := Validators{BodyHash: hash, Initialized: true}
	if used == 0 { // conditional-request validators only make sense for the main URL
		val.ETag, val.LastModified = resp.ETag, resp.LastModified
	}
	fresh, firstRun := w.store.Observe(name, val, items, w.now())
	w.save(ctx)
	relevant := w.filter(fresh)
	rep.Links, rep.New, rep.GrantRelated = len(items), len(fresh), len(relevant)

	if firstRun && !w.cfg.AlertOnFirstRun {
		rep.Status = "baseline" // existing documents are recorded, not alerted
		return rep
	}
	rep.Status = "ok"
	for _, it := range relevant {
		f := Finding{
			Kind: "grant", Source: name, Ministry: w.src.Ministry,
			Title: it.Title, URL: it.URL, Date: it.Date, FoundAt: w.now(),
			insecureTLS: w.src.InsecureTLS,
		}
		select {
		case w.out <- f:
		case <-ctx.Done():
			return rep
		}
	}
	return rep
}

func (w *Watcher) robotsOK(ctx context.Context) (bool, string) {
	checked, allowed, note := w.store.Robots(w.src.Name)
	if !checked.IsZero() && w.now().Sub(checked) < robotsRecheck {
		return allowed, note
	}
	allowed, note = w.fetcher.robotsCheck(ctx, w.src.URL, w.src.InsecureTLS)
	if ctx.Err() != nil {
		return true, "" // out of time; decide on the next run
	}
	w.store.SetRobots(w.src.Name, w.now(), allowed, note)
	return allowed, note
}

func (w *Watcher) filter(items []Item) []Item {
	keywords := w.src.Keywords
	if len(keywords) == 0 {
		keywords = w.cfg.Keywords
	}
	var out []Item
	for _, it := range items {
		if !w.src.MatchAll && !matchesAny(it, keywords) {
			continue
		}
		if len(w.src.Require) > 0 && !matchesAny(it, w.src.Require) {
			continue
		}
		out = append(out, it)
	}
	return out
}

func (w *Watcher) fail(ctx context.Context, rep SourceReport, msg string) SourceReport {
	n := w.store.Touch(w.src.Name, w.now(), msg)
	w.save(ctx)
	rep.Status, rep.Error = "failed", msg
	if n == unhealthyAfter {
		f := Finding{
			Kind: "health", Source: w.src.Name, Ministry: w.src.Ministry, URL: w.src.URL, FoundAt: w.now(),
			Title: fmt.Sprintf("failed %d checks in a row. Last error: %s", n, msg),
		}
		select {
		case w.out <- f:
		case <-ctx.Done():
		}
	}
	return rep
}

func (w *Watcher) save(ctx context.Context) {
	if w.deferSave {
		return
	}
	if ctx.Err() != nil { // still persist what we learned if the run was cut short
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
	}
	if err := w.store.Save(ctx); err != nil {
		w.log.Error("saving state failed", "err", err)
	}
}

func randDur(max time.Duration) time.Duration {
	if max <= 0 {
		return 0
	}
	return time.Duration(rand.Int63n(int64(max) + 1))
}

func hostOf(raw string) string {
	if u, err := url.Parse(raw); err == nil {
		return u.Host
	}
	return raw
}

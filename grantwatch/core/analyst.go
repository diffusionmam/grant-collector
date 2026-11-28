package core

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"
)

type Grantee struct {
	Name      string  `json:"name"`
	State     string  `json:"state,omitempty"`
	AmountINR float64 `json:"amount_inr,omitempty"`
}

type Analysis struct {
	IsGrantRelease bool      `json:"is_grant_release"`
	Scheme         string    `json:"scheme,omitempty"`
	Date           string    `json:"date,omitempty"`
	TotalINR       float64   `json:"total_amount_inr,omitempty"`
	GranteeCount   int       `json:"grantee_count,omitempty"`
	Grantees       []Grantee `json:"grantees,omitempty"`
	Summary        string    `json:"summary,omitempty"`
}

// Analyst is the only part of the swarm that uses an LLM, and it runs only on
// newly detected documents (a handful a week), so cost stays negligible.
// Claude reads scanned sanction orders directly, so no OCR step is needed.
type Analyst struct {
	apiKey, model, version string
	effort, endpoint       string
	maxBytes               int64
	fetcher                *Fetcher
	client                 *http.Client
	log                    *slog.Logger
}

// analystMaxTokens leaves room for the model's thinking as well as the JSON
// reply: current models think by default and that counts toward max_tokens.
const analystMaxTokens = 8000

// NewAnalyst returns nil (analysis disabled) unless the config enables it and
// ANTHROPIC_API_KEY is set.
func NewAnalyst(cfg *Config, f *Fetcher, log *slog.Logger) *Analyst {
	key := os.Getenv("ANTHROPIC_API_KEY")
	if !cfg.Analyst.Enabled || key == "" {
		return nil
	}
	version := os.Getenv("ANTHROPIC_VERSION")
	if version == "" {
		version = "2023-06-01"
	}
	return &Analyst{
		apiKey: key, model: cfg.Analyst.Model, version: version,
		effort: cfg.Analyst.Effort, endpoint: "https://api.anthropic.com/v1/messages",
		maxBytes: int64(cfg.Analyst.MaxDocMB) << 20,
		fetcher:  f, client: &http.Client{Timeout: 3 * time.Minute}, log: log,
	}
}

const analystPrompt = `This document was just published on the website of India's %s. Its link text was: %q.

Extract the grant, grant-in-aid, or financial assistance release it records. Reply with ONLY a JSON object (no prose, no code fences) with exactly these keys:
{"is_grant_release": bool, "scheme": string, "date": string, "total_amount_inr": number, "grantee_count": number, "grantees": [{"name": string, "state": string, "amount_inr": number}], "summary": string}

Rules: amounts are plain rupees as numbers (1 lakh = 100000, 1 crore = 10000000; tables often say "Rs. in lakhs" in a header). List at most 15 grantees, largest first; grantee_count is the full count. "date" is the sanction or release date as written. "summary" is one sentence under 30 words. Use "" or 0 when the document does not say. Never guess.`

// Enrich downloads a finding's document and asks Claude about it. Run
// downloads each document once and calls enrichDoc directly.
func (a *Analyst) Enrich(ctx context.Context, f *Finding) {
	if f.Kind != "grant" || f.URL == "" {
		return
	}
	resp, err := a.fetcher.Get(ctx, f.URL, f.insecureTLS, "", "", a.maxBytes)
	if err != nil || resp.Status != http.StatusOK {
		a.log.Warn("analyst could not download document", "url", f.URL, "err", err)
		return
	}
	a.enrichDoc(ctx, f, resp)
}

// enrichDoc asks Claude about a document that has already been downloaded.
func (a *Analyst) enrichDoc(ctx context.Context, f *Finding, resp *Response) {
	// On Vercel the run has a hard time limit; an alert without analysis
	// beats no alert at all.
	if dl, ok := ctx.Deadline(); ok && time.Until(dl) < 60*time.Second {
		a.log.Info("analyst skipped: not enough time left in this run", "url", f.URL)
		return
	}

	var doc map[string]any
	switch {
	case bytes.HasPrefix(resp.Body, []byte("%PDF")) || strings.Contains(resp.ContentType, "pdf"):
		doc = map[string]any{"type": "document", "source": map[string]any{
			"type": "base64", "media_type": "application/pdf",
			"data": base64.StdEncoding.EncodeToString(resp.Body),
		}}
	case strings.Contains(resp.ContentType, "html") || strings.HasPrefix(resp.ContentType, "text/"):
		doc = map[string]any{"type": "text", "text": "Page text:\n" + truncateRunes(pageText(resp.Body), 30000)}
	default:
		a.log.Info("analyst skipped unsupported file type", "url", f.URL, "content_type", resp.ContentType)
		return
	}

	ministry := f.Ministry
	if ministry == "" {
		ministry = "government"
	}
	reply, err := a.ask(ctx, doc, fmt.Sprintf(analystPrompt, ministry, f.Title))
	if err != nil {
		a.log.Warn("analyst request failed", "url", f.URL, "err", err)
		return
	}
	var an Analysis
	if err := json.Unmarshal([]byte(extractJSON(reply)), &an); err != nil {
		an = Analysis{Summary: truncateRunes(reply, 300)}
	}
	f.Analysis = &an
}

func (a *Analyst) ask(ctx context.Context, doc map[string]any, prompt string) (string, error) {
	body := map[string]any{
		"model":      a.model,
		"max_tokens": analystMaxTokens,
		"messages": []any{map[string]any{
			"role":    "user",
			"content": []any{doc, map[string]any{"type": "text", "text": prompt}},
		}},
	}
	if a.effort != "" {
		body["output_config"] = map[string]any{"effort": a.effort}
	}
	payload, err := json.Marshal(body)
	if err != nil {
		return "", err
	}

	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		if attempt > 0 && !sleepCtx(ctx, 30*time.Second) {
			return "", ctx.Err()
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.endpoint, bytes.NewReader(payload))
		if err != nil {
			return "", err
		}
		req.Header.Set("content-type", "application/json")
		req.Header.Set("x-api-key", a.apiKey)
		req.Header.Set("anthropic-version", a.version)

		resp, err := a.client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
			lastErr = fmt.Errorf("anthropic API %d", resp.StatusCode)
			continue
		}
		if resp.StatusCode != http.StatusOK {
			return "", fmt.Errorf("anthropic API %d: %s", resp.StatusCode, truncateRunes(string(raw), 300))
		}
		var out struct {
			StopReason string `json:"stop_reason"`
			Content    []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
		}
		if err := json.Unmarshal(raw, &out); err != nil {
			return "", err
		}
		// A cut-off reply is half a JSON object; sending the alert without
		// analysis beats putting that fragment in front of people.
		switch out.StopReason {
		case "max_tokens":
			return "", fmt.Errorf("reply cut off at max_tokens (%d)", analystMaxTokens)
		case "refusal":
			return "", fmt.Errorf("the model declined this document")
		}
		var sb strings.Builder
		for _, c := range out.Content {
			if c.Type == "text" {
				sb.WriteString(c.Text)
			}
		}
		return sb.String(), nil
	}
	return "", lastErr
}

func extractJSON(s string) string {
	start, end := strings.Index(s, "{"), strings.LastIndex(s, "}")
	if start < 0 || end <= start {
		return s
	}
	return s[start : end+1]
}

func truncateRunes(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

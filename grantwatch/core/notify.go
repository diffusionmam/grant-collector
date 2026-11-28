package core

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"
)

var ist = time.FixedZone("IST", 5*3600+30*60)

// Notifier batches findings that arrive close together into one message.
type Notifier struct {
	slackWebhook              string
	slackToken, slackChannel  string
	tgToken, tgChat           string
	backend                   Backend
	flushAfter                time.Duration
	client                    *http.Client
	log                       *slog.Logger
	slackAPI, telegramAPIBase string
}

func NewNotifier(backend Backend, log *slog.Logger) *Notifier {
	return &Notifier{
		slackWebhook:    os.Getenv("SLACK_WEBHOOK_URL"),
		slackToken:      os.Getenv("SLACK_BOT_TOKEN"),
		slackChannel:    os.Getenv("SLACK_CHANNEL_ID"),
		tgToken:         os.Getenv("TELEGRAM_BOT_TOKEN"),
		tgChat:          os.Getenv("TELEGRAM_CHAT_ID"),
		backend:         backend,
		flushAfter:      20 * time.Second,
		client:          &http.Client{Timeout: 20 * time.Second},
		log:             log,
		slackAPI:        "https://slack.com/api/chat.postMessage",
		telegramAPIBase: "https://api.telegram.org",
	}
}

func (n *Notifier) Channels() []string {
	ch := []string{"stdout", n.backend.Name()}
	if n.slackToken != "" && n.slackChannel != "" {
		ch = append(ch, "slack app")
	} else if n.slackWebhook != "" {
		ch = append(ch, "slack webhook")
	}
	if n.tgToken != "" && n.tgChat != "" {
		ch = append(ch, "telegram")
	}
	return ch
}

// Run consumes findings until the channel closes, then flushes what's left.
func (n *Notifier) Run(in <-chan Finding) {
	var batch []Finding
	var timer <-chan time.Time
	for {
		select {
		case f, ok := <-in:
			if !ok {
				n.flush(batch)
				return
			}
			batch = append(batch, f)
			if timer == nil {
				timer = time.After(n.flushAfter)
			}
		case <-timer:
			n.flush(batch)
			batch, timer = nil, nil
		}
	}
}

func (n *Notifier) flush(batch []Finding) {
	batch = dedupe(batch)
	if len(batch) == 0 {
		return
	}
	// Deliberately not tied to the run's context: alerts found just before a
	// deadline or shutdown should still go out.
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()

	if err := n.backend.AppendFindings(ctx, batch); err != nil {
		n.log.Error("recording findings failed", "err", err)
	}
	msg := FormatMessage(batch, time.Now())
	fmt.Println(msg)

	for _, chunk := range chunkText(msg, 3500) {
		switch {
		case n.slackToken != "" && n.slackChannel != "":
			body := map[string]any{"channel": n.slackChannel, "text": slackEscape(chunk), "unfurl_links": false, "unfurl_media": false}
			raw, err := n.postJSON(ctx, "slack", n.slackAPI, "Bearer "+n.slackToken, body)
			if err == nil {
				var r struct {
					OK    bool   `json:"ok"`
					Error string `json:"error"`
				}
				if json.Unmarshal(raw, &r) == nil && !r.OK {
					err = fmt.Errorf("slack: %s (is the bot invited to the channel?)", r.Error)
				}
			}
			if err != nil {
				n.log.Error("slack delivery failed", "err", err)
			}
		case n.slackWebhook != "":
			if _, err := n.postJSON(ctx, "slack", n.slackWebhook, "", map[string]any{"text": slackEscape(chunk)}); err != nil {
				n.log.Error("slack delivery failed", "err", err)
			}
		}
		if n.tgToken != "" && n.tgChat != "" {
			endpoint := n.telegramAPIBase + "/bot" + n.tgToken + "/sendMessage"
			body := map[string]any{"chat_id": n.tgChat, "text": chunk, "disable_web_page_preview": true}
			if _, err := n.postJSON(ctx, "telegram", endpoint, "", body); err != nil {
				n.log.Error("telegram delivery failed", "err", err)
			}
		}
	}
}

// dedupe keeps one finding per document. Two watched pages can link to the
// same file, as the PM POSHAN PAB page and its year page do.
func dedupe(batch []Finding) []Finding {
	seen := map[string]bool{}
	var out []Finding
	for _, f := range batch {
		if f.Kind == "grant" && f.URL != "" {
			k := canonicalKey(f.URL)
			if seen[k] {
				continue
			}
			seen[k] = true
		}
		out = append(out, f)
	}
	return out
}

// postJSON never includes the endpoint in returned errors, because Telegram
// and webhook URLs contain secrets.
func (n *Notifier) postJSON(ctx context.Context, label, endpoint, auth string, body any) ([]byte, error) {
	raw, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("%s: bad endpoint", label)
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	resp, err := n.client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return nil, fmt.Errorf("%s: %v", label, err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("%s: HTTP %d: %.300s", label, resp.StatusCode, out)
	}
	return out, nil
}

// FormatMessage renders a batch as plain text for Slack, Telegram and terminals.
func FormatMessage(batch []Finding, now time.Time) string {
	var grants, health []Finding
	for _, f := range batch {
		if f.Kind == "health" {
			health = append(health, f)
		} else {
			grants = append(grants, f)
		}
	}
	sort.SliceStable(grants, func(i, j int) bool {
		if grants[i].Ministry != grants[j].Ministry {
			return grants[i].Ministry < grants[j].Ministry
		}
		return grants[i].Source < grants[j].Source
	})

	var b strings.Builder
	if len(grants) > 0 {
		fmt.Fprintf(&b, "%d new grant-related item(s) · %s\n", len(grants), now.In(ist).Format("02 Jan 2006, 15:04 IST"))
		lastSource := ""
		for _, f := range grants {
			if f.Source != lastSource {
				fmt.Fprintf(&b, "\n[%s] %s\n", f.Ministry, f.Source)
				lastSource = f.Source
			}
			fmt.Fprintf(&b, "• %s\n  %s\n", f.Title, f.URL)
			if f.Date != "" {
				fmt.Fprintf(&b, "  Published: %s\n", istDate(f.Date))
			}
			if a := f.Analysis; a != nil {
				if line := analysisLine(a); line != "" {
					fmt.Fprintf(&b, "  %s\n", line)
				}
				if a.Summary != "" {
					prefix := ""
					if !a.IsGrantRelease && a.TotalINR == 0 && len(a.Grantees) == 0 {
						prefix = "(no grant details found) "
					}
					fmt.Fprintf(&b, "  %s%s\n", prefix, a.Summary)
				}
			}
			if f.Analysis == nil || f.Analysis.Summary == "" {
				if s := f.oneLiner(); s != "" {
					fmt.Fprintf(&b, "  %s\n", s)
				}
			}
		}
	}
	if len(health) > 0 {
		if b.Len() > 0 {
			b.WriteString("\n")
		}
		b.WriteString("Source health warning\n")
		for _, f := range health {
			fmt.Fprintf(&b, "• %s (%s): %s\n  %s\n", f.Source, f.Ministry, f.Title, f.URL)
		}
	}
	return strings.TrimRight(b.String(), "\n")
}

// oneLiner says what a document is: Claude's summary when the analyst ran,
// otherwise the description read from the document. It is empty when it
// would only repeat the title.
func (f Finding) oneLiner() string {
	s := f.Description
	if f.Analysis != nil && f.Analysis.Summary != "" {
		s = f.Analysis.Summary
	}
	if strings.EqualFold(strings.TrimSpace(s), strings.TrimSpace(f.Title)) {
		return ""
	}
	return s
}

func analysisLine(a *Analysis) string {
	var parts []string
	if a.TotalINR > 0 {
		parts = append(parts, formatINR(a.TotalINR))
	}
	if a.GranteeCount > 0 {
		parts = append(parts, fmt.Sprintf("%d grantee(s)", a.GranteeCount))
	} else if len(a.Grantees) > 0 {
		parts = append(parts, fmt.Sprintf("%d grantee(s)", len(a.Grantees)))
	}
	if a.Scheme != "" {
		parts = append(parts, a.Scheme)
	}
	if a.Date != "" {
		parts = append(parts, a.Date)
	}
	if len(a.Grantees) > 0 {
		top := a.Grantees[0]
		s := "largest: " + top.Name
		if top.AmountINR > 0 {
			s += " " + formatINR(top.AmountINR)
		}
		parts = append(parts, s)
	}
	return strings.Join(parts, " · ")
}

func formatINR(v float64) string {
	switch {
	case v >= 1e7:
		return fmt.Sprintf("₹%.2f crore", v/1e7)
	case v >= 1e5:
		return fmt.Sprintf("₹%.2f lakh", v/1e5)
	default:
		return fmt.Sprintf("₹%.0f", v)
	}
}

// slackEscape escapes the three characters Slack treats as markup.
func slackEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}

// chunkText splits on line boundaries so each piece fits a chat message limit.
func chunkText(s string, limit int) []string {
	var chunks []string
	var cur strings.Builder
	for _, line := range strings.Split(s, "\n") {
		for len(line) > limit {
			r := []rune(line)
			cut := limit / 4
			if cut > len(r) {
				cut = len(r)
			}
			chunks = append(chunks, string(r[:cut]))
			line = string(r[cut:])
		}
		if cur.Len()+len(line)+1 > limit && cur.Len() > 0 {
			chunks = append(chunks, strings.TrimRight(cur.String(), "\n"))
			cur.Reset()
		}
		cur.WriteString(line)
		cur.WriteString("\n")
	}
	if cur.Len() > 0 {
		chunks = append(chunks, strings.TrimRight(cur.String(), "\n"))
	}
	return chunks
}

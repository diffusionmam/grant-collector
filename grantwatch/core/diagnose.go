package core

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"sort"
	"sync"
	"syscall"
	"text/tabwriter"
	"time"
)

// DiagResult explains, for one URL, whether it works from this network and if
// not, what kind of block it is and what to do about it.
type DiagResult struct {
	Source       string `json:"source"`
	URL          string `json:"url"`
	Status       string `json:"status"`
	HTTPStatus   int    `json:"http_status,omitempty"`
	Links        int    `json:"links"`
	GrantRelated int    `json:"grant_related"`
	Robots       string `json:"-"` // shown by the CLI; in JSON a disallowed page already has status "robots"
	Hint         string `json:"hint,omitempty"`
	Error        string `json:"error,omitempty"`
	Millis       int64  `json:"ms"`
}

var hints = map[string]string{
	"timeout":       "No response at all. From outside India this usually means geo-fencing: run from India (Vercel region bom1, already set in vercel.json, an Indian VPS, or your own machine). From India, including bom1, it means the server is down, has moved to a new address, or blocks cloud IP ranges: open the site in a browser, update config.json if it has moved, or self-host on an Indian home or office connection.",
	"dns_failure":   "The hostname did not resolve from this network. Check the URL; if it works in your browser, this network's DNS is the problem.",
	"refused":       "The server refused the connection. Often a firewall rule against this network or IP range; compare from another Indian network.",
	"reset":         "The connection was cut mid-request. Some government firewalls do this to blocked regions or datacenter IP ranges; compare from another Indian network.",
	"tls_untrusted": "The certificate chain could not be verified, even after fetching missing intermediates. Use insecure_tls for this source only as a last resort.",
	"tls_hostname":  "The certificate does not match this hostname. Try the www/non-www variant as a fallback_url.",
	"tls_invalid":   "The site's certificate is expired or invalid. This is a problem on the server's side.",
	"forbidden":     "The server or its firewall refused this client. If this happens from an Indian network too, the site is deliberately blocking automated access: ask its Web Information Manager (named in the site footer) to allow grantwatch, and rely on the PIB feed meanwhile.",
	"bot_challenge": "The site returned a bot-check or block page instead of content. If this happens from an Indian network too, treat it as a deliberate block: contact the site's Web Information Manager, and rely on the PIB feed meanwhile.",
	"rate_limited":  "Too many requests from this IP. Increase the interval.",
	"not_found":     "The page has moved. Find the new listing page and update config.json.",
	"server_error":  "Server-side error, usually temporary.",
	"no_links":      "The page loaded but contained no links. It may be built by JavaScript or be an error page.",
	"js_rendered":   "The page builds its content in the browser with JavaScript, so its HTML has no links for grantwatch to read. Watch a different, server-rendered listing page for this ministry, or rely on the PIB feed for its press releases.",
	"robots":        "The site's robots.txt disallows this page, so grantwatch will not poll it. Use a different listing page or the PIB feed.",
}

var challengeMarkers = []string{
	"the requested url was rejected", "request rejected", "access denied", "captcha",
	"are you a robot", "verify you are human", "cf-browser-verification", "challenge-platform",
	"just a moment...", "your support id is",
}

// jsAppMarkers identify an empty single-page-app shell: Next.js, React, Angular, Vue.
var jsAppMarkers = []string{
	"__next_data__", `id="__next"`, "/_next/static/", "<app-root", "ng-version=",
	`<div id="root"></div>`, `<div id="app"></div>`, "data-reactroot",
}

func classifyErr(err error) (code, hint string) {
	var (
		dnsErr  *net.DNSError
		netErr  net.Error
		unknown x509.UnknownAuthorityError
		hostErr x509.HostnameError
		invalid x509.CertificateInvalidError
	)
	switch {
	case errors.As(err, &dnsErr):
		code = "dns_failure"
	case errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout()):
		code = "timeout"
	case errors.Is(err, syscall.ECONNREFUSED):
		code = "refused"
	case errors.Is(err, syscall.ECONNRESET) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF):
		code = "reset"
	case errors.As(err, &unknown):
		code = "tls_untrusted"
	case errors.As(err, &hostErr):
		code = "tls_hostname"
	case errors.As(err, &invalid):
		code = "tls_invalid"
	case errors.Is(err, errTooLarge):
		code = "too_large"
	default:
		code = "network_error"
	}
	return code, hints[code]
}

// classifyResponse labels an HTTP response; links < 0 means "not counted".
func classifyResponse(r *Response, links int) (code, hint string) {
	switch {
	case r.Status == 401 || r.Status == 403:
		code = "forbidden"
	case r.Status == 429:
		code = "rate_limited"
	case r.Status == 404 || r.Status == 410:
		code = "not_found"
	case r.Status >= 500:
		code = "server_error"
	case r.Status != 200:
		code = fmt.Sprintf("http_%d", r.Status)
	case links >= 0 && links < 5 && looksLikeChallenge(r.Body):
		code = "bot_challenge"
	case links >= 0 && links < 5 && containsAny(r.Body, jsAppMarkers):
		code = "js_rendered"
	case links == 0:
		code = "no_links"
	default:
		code = "ok"
	}
	return code, hints[code]
}

func looksLikeChallenge(body []byte) bool { return containsAny(body, challengeMarkers) }

// containsAny reports whether the first 64 KB of body contain any of the
// lowercase markers, ignoring case.
func containsAny(body []byte, markers []string) bool {
	if len(body) > 64<<10 {
		body = body[:64<<10]
	}
	lower := bytes.ToLower(body)
	for _, m := range markers {
		if bytes.Contains(lower, []byte(m)) {
			return true
		}
	}
	return false
}

// Diagnose tests every URL of every source once, from wherever it runs,
// without touching saved state.
func Diagnose(ctx context.Context, cfg *Config) []DiagResult {
	f := NewFetcher(cfg.UserAgentString(), cfg.Timeout.Duration)
	var (
		mu  sync.Mutex
		out []DiagResult
		wg  sync.WaitGroup
	)
	for _, src := range cfg.Sources {
		for _, u := range append([]string{src.URL}, src.FallbackURLs...) {
			wg.Add(1)
			go func(src Source, u string) {
				defer wg.Done()
				r := diagnoseURL(ctx, cfg, f, src, u)
				mu.Lock()
				out = append(out, r)
				mu.Unlock()
			}(src, u)
		}
	}
	wg.Wait()
	sort.Slice(out, func(i, j int) bool {
		if out[i].Source != out[j].Source {
			return out[i].Source < out[j].Source
		}
		return out[i].URL < out[j].URL
	})
	return out
}

func diagnoseURL(ctx context.Context, cfg *Config, f *Fetcher, src Source, u string) (res DiagResult) {
	start := time.Now()
	res = DiagResult{Source: src.Name, URL: u}
	defer func() { res.Millis = time.Since(start).Milliseconds() }()

	allowed, note := f.robotsCheck(ctx, u, src.InsecureTLS)
	res.Robots = note
	if !allowed {
		res.Status, res.Hint = "robots", hints["robots"]
		return res
	}

	resp, err := f.fetch(ctx, u, getOpts{insecure: src.InsecureTLS, maxBytes: maxPageBytes, attempts: 1})
	if err != nil {
		res.Status, res.Hint = classifyErr(err)
		res.Error = shortErr(err)
		return res
	}
	res.HTTPStatus = resp.Status
	links := -1
	if resp.Status == 200 {
		base, _ := url.Parse(resp.FinalURL)
		var items []Item
		if src.Kind == "rss" {
			items, _ = ParseRSS(resp.Body, base)
		} else {
			items = ExtractLinks(resp.Body, base, src.SameHostOnly)
		}
		links = len(items)
		w := &Watcher{src: src, cfg: cfg}
		res.Links, res.GrantRelated = links, len(w.filter(items))
	}
	res.Status, res.Hint = classifyResponse(resp, links)
	return res
}

// PrintDiagnosis renders results as a table followed by one hint per problem.
func PrintDiagnosis(out io.Writer, results []DiagResult) {
	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "SOURCE\tHOST\tSTATUS\tHTTP\tLINKS\tGRANT\tTIME\tROBOTS.TXT")
	for _, r := range results {
		httpCol := "-"
		if r.HTTPStatus > 0 {
			httpCol = fmt.Sprint(r.HTTPStatus)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%d\t%.1fs\t%s\n", r.Source, hostOf(r.URL), r.Status, httpCol,
			r.Links, r.GrantRelated, float64(r.Millis)/1000, r.Robots)
	}
	tw.Flush()

	shown := map[string]bool{}
	for _, r := range results {
		if r.Status == "ok" || r.Hint == "" || shown[r.Status] {
			continue
		}
		shown[r.Status] = true
		fmt.Fprintf(out, "\n%s: %s\n", r.Status, r.Hint)
		if r.Error != "" {
			fmt.Fprintf(out, "  e.g. %s → %s\n", hostOf(r.URL), r.Error)
		}
	}
}

func shortErr(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	s := err.Error()
	if len(s) > 160 {
		s = s[:160] + "…"
	}
	return s
}

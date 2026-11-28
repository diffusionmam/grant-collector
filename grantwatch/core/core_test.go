package core

import (
	"bytes"
	"compress/zlib"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

func init() {
	// Keep tests hermetic even if the developer's shell has real credentials.
	for _, k := range []string{"ANTHROPIC_API_KEY", "SLACK_WEBHOOK_URL", "SLACK_BOT_TOKEN", "TELEGRAM_BOT_TOKEN",
		"UPSTASH_REDIS_REST_URL", "KV_REST_API_URL", "VERCEL"} {
		os.Unsetenv(k)
	}
}

// ---------------------------------------------------------------- extraction

func TestExtractLinks(t *testing.T) {
	base, _ := url.Parse("https://www.indiaculture.gov.in/aboutus-finance-budget")
	page := `
	<script>var s = '<a href="/fake">no</a>';</script>
	<!-- <a href="/commented">no</a> -->
	<a href="/sites/default/files/Schemes/Details_of_Grants_11062025.pdf" title="x">
	   Details of grants given to Autonomous Bodies <img src="pdf.png">PDF file that opens in a new Window (120.5 KB)</a>
	<a href='/sites/default/files/Schemes/Details of Grant/statement_of_ABs.pdf'></a>
	<a href="mailto:x@gov.in">mail</a> <a href="#top">top</a> <a href="javascript:void(0)">js</a>
	<a href="https://www.mygov.in/">MyGov</a>
	<a class=nav href=/press-release>Press &amp; Media</a>
	<a href="/files/inline-documents/notice_12112026.pdf">View <span>PDF file that opens in a new window</span></a>
	<a href="/files/orders/Sanction_Order_48th_Meeting.pdf" title="Sanction order, 48th meeting">देखें</a>`

	got := map[string]string{}
	for _, it := range ExtractLinks([]byte(page), base, true) {
		got[it.URL] = it.Title
	}
	want := map[string]string{
		"https://www.indiaculture.gov.in/sites/default/files/Schemes/Details_of_Grants_11062025.pdf":            "Details of grants given to Autonomous Bodies",
		"https://www.indiaculture.gov.in/sites/default/files/Schemes/Details%20of%20Grant/statement_of_ABs.pdf": "statement of ABs",
		"https://www.indiaculture.gov.in/press-release":                                                         "Press & Media",
		// Generic "View"/"देखें" labels fall back to the title attribute, then the file name.
		"https://www.indiaculture.gov.in/files/inline-documents/notice_12112026.pdf":   "notice 12112026",
		"https://www.indiaculture.gov.in/files/orders/Sanction_Order_48th_Meeting.pdf": "Sanction order, 48th meeting",
	}
	if len(got) != len(want) {
		t.Fatalf("got %d links, want %d: %#v", len(got), len(want), got)
	}
	for u, title := range want {
		if got[u] != title {
			t.Errorf("%s: title %q, want %q", u, got[u], title)
		}
	}
	if canonicalKey("https://www.indiaculture.gov.in/a.pdf") != canonicalKey("http://indiaculture.gov.in/a.pdf") {
		t.Error("canonicalKey should ignore scheme and www.")
	}
}

func TestMatchesAnyAndRSS(t *testing.T) {
	kw := []string{"grant", "sanction", "instalment", "अनुदान"}
	for _, c := range []struct {
		it   Item
		want bool
	}{
		{Item{URL: "https://x.gov.in/files/CFPGSanctionOrders/45th_Meeting.pdf", Title: "45th Meeting"}, true},
		{Item{URL: "https://x.gov.in/a.pdf", Title: "Release of 2nd Instalment"}, true},
		{Item{URL: "https://x.gov.in/a.pdf", Title: "अनुदान सूची"}, true},
		{Item{URL: "https://x.gov.in/press-release", Title: "Yoga Day celebrations"}, false},
	} {
		if got := matchesAny(c.it, kw); got != c.want {
			t.Errorf("matchesAny(%q) = %v, want %v", c.it.Title, got, c.want)
		}
	}

	feed := "\xef\xbb\xbf" + `<?xml version="1.0" encoding="utf-8"?><rss version="2.0"><channel>
	<item><title>Ministry of Culture releases grants &amp; awards</title><link>https://pib.gov.in/PressReleasePage.aspx?PRID=1</link><pubDate>Fri, 27 Nov 2026 10:00:00 +0530</pubDate></item>
	<item><title>Unrelated</title><link>/PressReleasePage.aspx?PRID=2</link></item></channel></rss>`
	base, _ := url.Parse("https://pib.gov.in/RssMain.aspx")
	items, err := ParseRSS([]byte(feed), base)
	if err != nil || len(items) != 2 || items[1].URL != "https://pib.gov.in/PressReleasePage.aspx?PRID=2" {
		t.Fatalf("ParseRSS: %v %#v", err, items)
	}
}

// ---------------------------------------------------------------- robots.txt

func TestRobots(t *testing.T) {
	drupal := `# Drupal default
User-agent: *
Crawl-delay: 10
Disallow: /admin/
Disallow: /search/
Disallow: /user/login/
Disallow: /*.php$
Allow: /misc/*.css$`
	r := parseRobots([]byte(drupal), ProductToken)
	for path, want := range map[string]bool{
		"/aboutus-finance-budget": true, "/en/documents-reports-category/miscellaneous": true,
		"/admin/config": false, "/search/node": false, "/index.php": false, "/index.php?x=1": true,
	} {
		if got := r.allowed(path); got != want {
			t.Errorf("drupal robots: allowed(%q) = %v, want %v", path, got, want)
		}
	}

	specific := "User-agent: *\nAllow: /\n\nUser-agent: GrantWatch\nUser-agent: other\nDisallow: /reports\nAllow: /reports/public\n"
	r = parseRobots([]byte(specific), ProductToken)
	if r.allowed("/reports/2025") || !r.allowed("/reports/public/x") || !r.allowed("/home") {
		t.Error("agent-specific group with longest-match not applied correctly")
	}
}

// ---------------------------------------------------------------- fake ministry site

type route struct {
	status int
	body   string
	etag   string
}

type fakeSite struct {
	mu     sync.Mutex
	routes map[string]route
	hits   map[string]int
}

func newFakeSite() *fakeSite { return &fakeSite{routes: map[string]route{}, hits: map[string]int{}} }

func (s *fakeSite) set(path string, r route) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.routes[path] = r
}

func (s *fakeSite) count(path string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hits[path]
}

func (s *fakeSite) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	rt, ok := s.routes[r.URL.Path]
	s.hits[r.URL.Path]++
	s.mu.Unlock()
	if !ok {
		http.NotFound(w, r)
		return
	}
	if rt.etag != "" && r.Header.Get("If-None-Match") == rt.etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	if rt.etag != "" {
		w.Header().Set("ETag", rt.etag)
	}
	if rt.status != 0 {
		w.WriteHeader(rt.status)
	}
	io.WriteString(w, rt.body)
}

func newTestWatcher(t *testing.T, src Source) (*Watcher, *Store, chan Finding) {
	t.Helper()
	store, err := OpenStore(context.Background(), &FileBackend{StatePath: filepath.Join(t.TempDir(), "state.json")})
	if err != nil {
		t.Fatal(err)
	}
	cfg, _ := ParseConfig([]byte(`{"keywords":["grant","sanction","installment"],"sources":[{"name":"x","url":"http://x"}]}`))
	out := make(chan Finding, 20)
	if src.Kind == "" {
		src.Kind = "html"
	}
	w := &Watcher{src: src, cfg: cfg, fetcher: NewFetcher("test", 3*time.Second), store: store, out: out, log: quiet, now: time.Now}
	return w, store, out
}

func TestWatcherLifecycle(t *testing.T) {
	site := newFakeSite()
	srv := httptest.NewServer(site)
	defer srv.Close()

	page := `<a href="/files/Details_of_Grants_2024.pdf">Details of Grants 2024-25</a><a href="/about">About us</a>`
	site.set("/finance", route{body: page, etag: `"v1"`})
	w, store, out := newTestWatcher(t, Source{Name: "test", Ministry: "Ministry of Culture", URL: srv.URL + "/finance", SameHostOnly: true})
	ctx := context.Background()

	if rep := w.Check(ctx); rep.Status != "baseline" || len(out) != 0 {
		t.Fatalf("first run should record a quiet baseline, got %+v and %d findings", rep, len(out))
	}
	if rep := w.Check(ctx); rep.Status != "not_modified" {
		t.Fatalf("want not_modified via ETag, got %+v", rep)
	}

	site.set("/finance", route{etag: `"v2"`, body: page +
		`<a href="/files/CFPGSanctionOrders/46th_Meeting_1st_installment.pdf">46th Meeting 1st installment</a><a href="/events/yoga-day">Yoga Day</a>`})
	rep := w.Check(ctx)
	if rep.Status != "ok" || rep.New != 2 || rep.GrantRelated != 1 || len(out) != 1 {
		t.Fatalf("want exactly one grant finding, got %+v and %d findings", rep, len(out))
	}
	if f := <-out; !strings.HasSuffix(f.URL, "46th_Meeting_1st_installment.pdf") || f.Kind != "grant" {
		t.Fatalf("unexpected finding %+v", f)
	}

	// The page turns into a firewall block page: one health alert after 6 failures.
	site.set("/finance", route{body: "<html><body>The requested URL was rejected. Your support ID is: 123</body></html>"})
	for i := 0; i < unhealthyAfter+2; i++ {
		rep = w.Check(ctx)
	}
	if rep.Status != "failed" || !strings.HasPrefix(rep.Error, "bot_challenge") {
		t.Fatalf("want classified failure, got %+v", rep)
	}
	if len(out) != 1 || (<-out).Kind != "health" {
		t.Fatal("want exactly one health alert")
	}

	// State survives a restart.
	if err := store.Save(ctx); err != nil {
		t.Fatal(err)
	}
	re, _ := OpenStore(ctx, store.backend)
	if n := len(re.src["test"].Seen); n != 4 {
		t.Fatalf("want 4 remembered links after reload, got %d", n)
	}
}

func TestFallbackURL(t *testing.T) {
	site := newFakeSite()
	srv := httptest.NewServer(site)
	defer srv.Close()
	site.set("/primary", route{status: 403, body: "Forbidden"})
	site.set("/mirror", route{body: `<a href="/files/sanction_order.pdf">Sanction order</a>`})

	w, _, _ := newTestWatcher(t, Source{Name: "fb", URL: srv.URL + "/primary", FallbackURLs: []string{srv.URL + "/mirror"}})
	rep := w.Check(context.Background())
	if rep.Status != "baseline" || !strings.HasSuffix(rep.URL, "/mirror") || rep.Links != 1 {
		t.Fatalf("want success via fallback, got %+v", rep)
	}
}

func TestRobotsDisallowStopsPolling(t *testing.T) {
	site := newFakeSite()
	srv := httptest.NewServer(site)
	defer srv.Close()
	site.set("/robots.txt", route{body: "User-agent: *\nDisallow: /private/\n"})
	site.set("/private/grants", route{body: `<a href="/g.pdf">grant</a>`})

	w, _, _ := newTestWatcher(t, Source{Name: "r", URL: srv.URL + "/private/grants"})
	rep := w.Check(context.Background())
	if rep.Status != "failed" || !strings.Contains(rep.Error, "robots.txt disallows") {
		t.Fatalf("want robots failure, got %+v", rep)
	}
	if site.count("/private/grants") != 0 {
		t.Fatal("a disallowed page must not be fetched")
	}
}

// ---------------------------------------------------------------- failure classification

func TestClassification(t *testing.T) {
	// A server that accepts connections and never answers: what a geo-fence
	// that silently drops traffic looks like.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()
	f := NewFetcher("test", 300*time.Millisecond)
	_, err = f.fetch(context.Background(), "http://"+ln.Addr().String()+"/", getOpts{maxBytes: 1 << 20, attempts: 1})
	if code, hint := classifyErr(err); code != "timeout" || !strings.Contains(hint, "bom1") {
		t.Fatalf("silent server: got %q (%v)", code, err)
	}

	for _, c := range []struct {
		r    Response
		want string
	}{
		{Response{Status: 403}, "forbidden"},
		{Response{Status: 429}, "rate_limited"},
		{Response{Status: 200, Body: []byte("Request Rejected. Your support ID is: 99")}, "bot_challenge"},
		{Response{Status: 200, Body: []byte("<html>hello</html>")}, "no_links"},
		// education.gov.in became a Next.js app, and dsel.education.gov.in an Angular one:
		// both serve an empty shell that the browser fills in.
		{Response{Status: 200, Body: []byte(`<html><body><div id="__next"></div><script id="__NEXT_DATA__" type="application/json">{"page":"/[slug]"}</script></body></html>`)}, "js_rendered"},
		{Response{Status: 200, Body: []byte(`<html><head><title>UDISE+</title></head><body><app-root></app-root><script src="main.js" type="module"></script></body></html>`)}, "js_rendered"},
	} {
		links := 0
		if code, _ := classifyResponse(&c.r, links); code != c.want {
			t.Errorf("classifyResponse(%d) = %s, want %s", c.r.Status, code, c.want)
		}
	}
}

// ---------------------------------------------------------------- TLS: missing intermediate

func TestMissingIntermediateIsFetchedViaAIA(t *testing.T) {
	aiaSrv := httptest.NewServer(nil) // handler set below once the intermediate exists
	defer aiaSrv.Close()

	roots, leafWithAIA, interDER := testChain(t, aiaSrv.URL+"/inter.crt")
	var hits atomic.Int32
	aiaSrv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1); w.Write(interDER) })

	serve := func(cert tls.Certificate) *httptest.Server {
		s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") }))
		s.TLS = &tls.Config{Certificates: []tls.Certificate{cert}} // leaf only: the intermediate is missing
		s.StartTLS()
		return s
	}
	good := serve(leafWithAIA)
	defer good.Close()

	f := newFetcher("test", 5*time.Second, roots)
	resp, err := f.fetch(context.Background(), good.URL, getOpts{maxBytes: 1 << 20, attempts: 1})
	if err != nil || resp.Status != 200 || hits.Load() != 1 {
		t.Fatalf("incomplete chain should be repaired via one AIA download, got err=%v hits=%d", err, hits.Load())
	}
	// A fresh TLS handshake reuses the cached intermediate instead of downloading it again.
	f.secure.Transport.(*http.Transport).CloseIdleConnections()
	if _, err := f.fetch(context.Background(), good.URL+"/again", getOpts{maxBytes: 1 << 20, attempts: 1}); err != nil || hits.Load() != 1 {
		t.Fatalf("intermediate should be cached, err=%v hits=%d", err, hits.Load())
	}

	_, leafNoAIA, _ := testChain(t, "")
	bad := serve(leafNoAIA)
	defer bad.Close()
	_, err = f.fetch(context.Background(), bad.URL, getOpts{maxBytes: 1 << 20, attempts: 1})
	if code, _ := classifyErr(err); code != "tls_untrusted" {
		t.Fatalf("unverifiable chain must be rejected as tls_untrusted, got %q (%v)", code, err)
	}
}

// Some servers send an intermediate from an unrelated chain (culture.gov.in
// does). The gap must be filled from the leaf's own AIA URL, not from the
// stray certificate at the end of what the server sent.
func TestWrongIntermediateIsReplacedViaAIA(t *testing.T) {
	aiaSrv := httptest.NewServer(nil)
	defer aiaSrv.Close()
	roots, leaf, interDER := testChain(t, aiaSrv.URL+"/inter.crt")
	aiaSrv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(interDER) })
	_, _, strayDER := testChain(t, "") // an intermediate that belongs to some other chain

	leafCert, _ := x509.ParseCertificate(leaf.Certificate[0])
	inter, _ := x509.ParseCertificate(interDER)
	stray, _ := x509.ParseCertificate(strayDER)
	if chainTop(leafCert, []*x509.Certificate{stray, inter}) != inter || chainTop(leafCert, []*x509.Certificate{stray}) != leafCert {
		t.Fatal("chainTop must follow only certificates that really link to the leaf")
	}

	leaf.Certificate = append(leaf.Certificate, strayDER) // what the server sends: leaf + stray
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") }))
	s.TLS = &tls.Config{Certificates: []tls.Certificate{leaf}}
	s.StartTLS()
	defer s.Close()

	f := newFetcher("test", 5*time.Second, roots)
	resp, err := f.fetch(context.Background(), s.URL, getOpts{maxBytes: 1 << 20, attempts: 1})
	if err != nil || resp.Status != 200 {
		t.Fatalf("a stray intermediate should be bypassed via the leaf's AIA URL, got %v", err)
	}
}

func testChain(t *testing.T, aiaURL string) (*x509.CertPool, tls.Certificate, []byte) {
	t.Helper()
	key := func() *ecdsa.PrivateKey { k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader); return k }
	now := time.Now()
	rootKey, interKey, leafKey := key(), key(), key()
	ca := func(serial int64, cn string) *x509.Certificate {
		return &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn},
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true,
			BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	}
	rootTmpl := ca(1, "Test Root")
	rootDER, _ := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	root, _ := x509.ParseCertificate(rootDER)
	interDER, _ := x509.CreateCertificate(rand.Reader, ca(2, "Test Intermediate"), root, &interKey.PublicKey, rootKey)
	inter, _ := x509.ParseCertificate(interDER)
	leafTmpl := &x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "127.0.0.1"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	if aiaURL != "" {
		leafTmpl.IssuingCertificateURL = []string{aiaURL}
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, inter, &leafKey.PublicKey, interKey)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	return pool, tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}, interDER
}

// ---------------------------------------------------------------- Upstash Redis backend

type fakeUpstash struct {
	mu    sync.Mutex
	kv    map[string]string
	lists map[string][]string
}

func (f *fakeUpstash) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer tok" {
		w.WriteHeader(401)
		json.NewEncoder(w).Encode(map[string]string{"error": "unauthorized"})
		return
	}
	var a []string
	json.NewDecoder(r.Body).Decode(&a)
	reply := func(v any) { json.NewEncoder(w).Encode(map[string]any{"result": v}) }
	switch strings.ToUpper(a[0]) {
	case "GET":
		if v, ok := f.kv[a[1]]; ok {
			reply(v)
		} else {
			reply(nil)
		}
	case "SET":
		if len(a) > 3 && strings.EqualFold(a[3], "NX") {
			if _, exists := f.kv[a[1]]; exists {
				reply(nil)
				return
			}
		}
		f.kv[a[1]] = a[2]
		reply("OK")
	case "LPUSH":
		for _, v := range a[2:] {
			f.lists[a[1]] = append([]string{v}, f.lists[a[1]]...)
		}
		reply(len(f.lists[a[1]]))
	case "LTRIM", "LRANGE":
		l := f.lists[a[1]]
		start, _ := strconv.Atoi(a[2])
		stop, _ := strconv.Atoi(a[3])
		if stop >= len(l) {
			stop = len(l) - 1
		}
		var part []string
		if start <= stop {
			part = append(part, l[start:stop+1]...)
		}
		if strings.ToUpper(a[0]) == "LTRIM" {
			f.lists[a[1]] = part
			reply("OK")
		} else {
			reply(part)
		}
	case "EVAL":
		if f.kv[a[3]] == a[4] {
			delete(f.kv, a[3])
			reply(1)
		} else {
			reply(0)
		}
	default:
		w.WriteHeader(400)
		json.NewEncoder(w).Encode(map[string]string{"error": "unknown command " + a[0]})
	}
}

func TestRedisBackend(t *testing.T) {
	srv := httptest.NewServer(&fakeUpstash{kv: map[string]string{}, lists: map[string][]string{}})
	defer srv.Close()
	ctx := context.Background()
	b := NewRedisBackend(srv.URL, "tok")

	if raw, err := b.LoadState(ctx); err != nil || raw != nil {
		t.Fatalf("empty state: %q %v", raw, err)
	}
	if err := b.SaveState(ctx, []byte(`{"a":{"initialized":true}}`)); err != nil {
		t.Fatal(err)
	}
	if raw, _ := b.LoadState(ctx); string(raw) != `{"a":{"initialized":true}}` {
		t.Fatalf("state round-trip: %q", raw)
	}

	b.AppendFindings(ctx, []Finding{{Kind: "grant", Title: "first"}, {Kind: "grant", Title: "second"}})
	b.AppendFindings(ctx, []Finding{{Kind: "grant", Title: "third"}})
	got, err := b.RecentFindings(ctx, 2)
	if err != nil || len(got) != 2 || got[0].Title != "third" || got[1].Title != "second" {
		t.Fatalf("want newest first, got %+v %v", got, err)
	}

	unlock, ok, err := b.TryLock(ctx, time.Minute)
	if err != nil || !ok {
		t.Fatalf("first lock should succeed: %v", err)
	}
	if _, ok2, _ := b.TryLock(ctx, time.Minute); ok2 {
		t.Fatal("second lock must fail while the first is held")
	}
	unlock()
	if _, ok3, _ := b.TryLock(ctx, time.Minute); !ok3 {
		t.Fatal("lock should be free after unlock")
	}

	if _, err := NewRedisBackend(srv.URL, "wrong").LoadState(ctx); err == nil {
		t.Fatal("bad token must surface an error")
	}
}

// ---------------------------------------------------------------- HTTP endpoints

func testServer(t *testing.T, siteURL string) *Server {
	t.Helper()
	cfg, err := ParseConfig([]byte(fmt.Sprintf(`{"keywords":["grant"],"sources":[
		{"name":"culture-finance-budget","ministry":"Ministry of Culture","url":%q}]}`, siteURL)))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	return &Server{Config: cfg, Logger: quiet,
		Backend: &FileBackend{StatePath: filepath.Join(dir, "state.json"), FindingsPath: filepath.Join(dir, "findings.jsonl")}}
}

func TestCronEndpoint(t *testing.T) {
	site := newFakeSite()
	srv := httptest.NewServer(site)
	defer srv.Close()
	site.set("/finance", route{body: `<a href="/g/grant_release.pdf">Grant release</a>`})
	s := testServer(t, srv.URL+"/finance")
	t.Setenv("CRON_SECRET", "s3cret")

	rec := httptest.NewRecorder()
	s.Cron(rec, httptest.NewRequest("GET", "/api/cron", nil))
	if rec.Code != 401 {
		t.Fatalf("unauthenticated run must be refused, got %d", rec.Code)
	}

	req := httptest.NewRequest("GET", "/api/cron", nil)
	req.Header.Set("Authorization", "Bearer s3cret")
	rec = httptest.NewRecorder()
	s.Cron(rec, req)
	var body struct {
		Sources []SourceReport `json:"sources"`
	}
	json.Unmarshal(rec.Body.Bytes(), &body)
	if rec.Code != 200 || len(body.Sources) != 1 || body.Sources[0].Status != "baseline" {
		t.Fatalf("want a baseline run, got %d %s", rec.Code, rec.Body.String())
	}
}

func signedSlackRequest(secret, body string) *http.Request {
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte("v0:" + ts + ":" + body))
	req := httptest.NewRequest("POST", "/api/slack", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Slack-Request-Timestamp", ts)
	req.Header.Set("X-Slack-Signature", "v0="+hex.EncodeToString(mac.Sum(nil)))
	return req
}

func TestSlackCommand(t *testing.T) {
	s := testServer(t, "https://example.invalid/")
	t.Setenv("SLACK_SIGNING_SECRET", "shh")
	ctx := context.Background()
	s.Backend.AppendFindings(ctx, []Finding{{Kind: "grant", Source: "culture-finance-budget", Ministry: "Ministry of Culture",
		Title: "Release of 1st Instalment <46th CFPG>", URL: "https://www.indiaculture.gov.in/a.pdf", FoundAt: time.Now(),
		Analysis: &Analysis{IsGrantRelease: true, TotalINR: 2500000, GranteeCount: 3}}})

	reply := func(req *http.Request) (int, string) {
		rec := httptest.NewRecorder()
		s.Slack(rec, req)
		var out struct{ Text string }
		json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out.Text
	}

	unsigned := httptest.NewRequest("POST", "/api/slack", strings.NewReader("command=%2Fgrants&text="))
	if code, _ := reply(unsigned); code != 401 {
		t.Fatalf("unsigned request must be rejected, got %d", code)
	}

	code, text := reply(signedSlackRequest("shh", "command=%2Fgrants&text="))
	if code != 200 || !strings.Contains(text, "<https://www.indiaculture.gov.in/a.pdf|Release of 1st Instalment &lt;46th CFPG&gt;>") ||
		!strings.Contains(text, "₹25.00 lakh · 3 grantee(s)") {
		t.Fatalf("latest: %d %q", code, text)
	}

	if _, text = reply(signedSlackRequest("shh", "command=%2Fgrants&text=status")); !strings.Contains(text, "culture-finance-budget") {
		t.Fatalf("status: %q", text)
	}

	old := signedSlackRequest("shh", "command=%2Fgrants&text=")
	old.Header.Set("X-Slack-Request-Timestamp", strconv.FormatInt(time.Now().Add(-10*time.Minute).Unix(), 10))
	if code, _ := reply(old); code != 401 {
		t.Fatal("stale (replayed) requests must be rejected")
	}
}

func TestFormatMessage(t *testing.T) {
	msg := FormatMessage([]Finding{
		{Kind: "grant", Source: "culture-finance-budget", Ministry: "Ministry of Culture", Title: "Details of Grants",
			URL: "https://x/a.pdf", Analysis: &Analysis{IsGrantRelease: true, TotalINR: 44520000000, GranteeCount: 38,
				Grantees: []Grantee{{Name: "PMML", AmountINR: 445200000}}, Scheme: "GIA to Autonomous Bodies"}},
		{Kind: "health", Source: "moe-misc-documents", Ministry: "Ministry of Education", Title: "failed 6 checks", URL: "https://y"},
	}, time.Date(2026, 11, 27, 8, 35, 0, 0, time.UTC))
	for _, want := range []string{"1 new grant-related item(s) · 27 Nov 2026, 14:05 IST", "₹4452.00 crore",
		"38 grantee(s)", "largest: PMML ₹44.52 crore", "Source health warning"} {
		if !strings.Contains(msg, want) {
			t.Errorf("message missing %q:\n%s", want, msg)
		}
	}
}

func TestEmbeddedConfigLoads(t *testing.T) {
	cfg, err := LoadConfig("")
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Sources) != 13 || !strings.HasPrefix(cfg.UserAgentString(), "Mozilla/5.0 (compatible; grantwatch/") {
		t.Fatalf("unexpected embedded config: %d sources, UA %q", len(cfg.Sources), cfg.UserAgentString())
	}
	if cfg.Analyst.Model != "claude-haiku-5-5" || cfg.Analyst.Effort != "low" {
		t.Fatalf("unexpected analyst config: %+v", cfg.Analyst)
	}
}

// ---------------------------------------------------------------- deployment robustness

// The whole Vercel path: a baseline run, then a run that finds a new grant
// document, records it for /grants, and remembers it for the next run.
func TestCronFindsNewDocumentAndRemembersIt(t *testing.T) {
	site := newFakeSite()
	srv := httptest.NewServer(site)
	defer srv.Close()
	page := `<a href="/g/old_grant.pdf">Grant release 2024</a>`
	site.set("/finance", route{body: page})
	s := testServer(t, srv.URL+"/finance")
	t.Setenv("CRON_SECRET", "s3cret")

	run := func() []SourceReport {
		req := httptest.NewRequest("GET", "/api/cron", nil)
		req.Header.Set("Authorization", "Bearer s3cret")
		rec := httptest.NewRecorder()
		s.Cron(rec, req)
		var body struct {
			Sources []SourceReport `json:"sources"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || rec.Code != 200 {
			t.Fatalf("cron: %d %s", rec.Code, rec.Body.String())
		}
		return body.Sources
	}
	if r := run(); r[0].Status != "baseline" {
		t.Fatalf("want baseline, got %+v", r[0])
	}
	site.set("/finance", route{body: page + `<a href="/g/new_grant_release.pdf">Release of grant 2025</a>`})
	site.set("/g/new_grant_release.pdf", route{body: string(simplePDF(
		"Government of India", "Subject: Release of 2nd instalment of grant-in-aid to Lalit Kala Akademi - reg.",
		"The undersigned is directed to convey the sanction of the President."))})
	if r := run(); r[0].Status != "ok" || r[0].New != 1 || r[0].GrantRelated != 1 {
		t.Fatalf("want one new grant document, got %+v", r[0])
	}
	fs, err := s.Backend.RecentFindings(context.Background(), 5)
	if err != nil || len(fs) != 1 || !strings.HasSuffix(fs[0].URL, "/g/new_grant_release.pdf") {
		t.Fatalf("want the finding recorded for /grants, got %+v, %v", fs, err)
	}
	const subject = "Release of 2nd instalment of grant-in-aid to Lalit Kala Akademi"
	if fs[0].Description != subject {
		t.Fatalf("want the PDF's subject as the description, got %q", fs[0].Description)
	}
	if latest := s.slackLatest(context.Background(), 5); !strings.Contains(latest, subject) {
		t.Fatalf("/grants should show the description, got %q", latest)
	}

	// The same list without Slack: /api/status?latest=N, behind CRON_SECRET.
	rec := httptest.NewRecorder()
	s.Status(rec, httptest.NewRequest("GET", "/api/status?latest=5", nil))
	if rec.Code != 401 {
		t.Fatalf("?latest must need CRON_SECRET too, got %d", rec.Code)
	}
	status := func(query string) (string, statusReport) {
		req := httptest.NewRequest("GET", "/api/status"+query, nil)
		req.Header.Set("Authorization", "Bearer s3cret")
		rec := httptest.NewRecorder()
		s.Status(rec, req)
		var rep statusReport
		if err := json.Unmarshal(rec.Body.Bytes(), &rep); err != nil || rec.Code != 200 {
			t.Fatalf("status%s: %d %s", query, rec.Code, rec.Body.String())
		}
		return rec.Body.String(), rep
	}
	body, rep := status("?latest=5")
	if rep.Latest == nil || len(*rep.Latest) != 1 {
		t.Fatalf("?latest: want one document, got %s", body)
	}
	doc := (*rep.Latest)[0]
	if doc.Description != subject || doc.Ministry != "Ministry of Culture" ||
		!strings.HasSuffix(doc.Link, "/g/new_grant_release.pdf") || !strings.HasSuffix(doc.Found, " IST") {
		t.Fatalf("?latest: want title, description, ministry, link and IST time, got %+v", doc)
	}
	if len(rep.Sources) != 1 || rep.Sources[0].Status != "ok" || rep.Sources[0].Ministry != "Ministry of Culture" ||
		!strings.HasSuffix(rep.Sources[0].LastChecked, " IST") {
		t.Fatalf("sources: want one healthy source with an IST time, got %+v", rep.Sources)
	}
	for _, internal := range []string{"robots", "body_hash", "etag"} {
		if strings.Contains(body, internal) {
			t.Errorf("the report should leave out internal field %q:\n%s", internal, body)
		}
	}
	if body, _ := status("?raw=1"); !strings.Contains(body, "body_hash") {
		t.Errorf("?raw=1 should include the stored state:\n%s", body)
	}
	if r := run(); r[0].Status != "unchanged" {
		t.Fatalf("an unchanged page must not alert again, got %+v", r[0])
	}
}

// In a single-pass run nothing is saved until the alerts have gone out, so a
// function killed mid-run cannot mark documents as seen without alerting.
func TestSinglePassRunSavesOnlyAfterAlerts(t *testing.T) {
	site := newFakeSite()
	srv := httptest.NewServer(site)
	defer srv.Close()
	site.set("/finance", route{body: `<a href="/g/grant.pdf">Grant release</a>`})

	w, store, _ := newTestWatcher(t, Source{Name: "test", URL: srv.URL + "/finance"})
	w.deferSave = true
	if rep := w.Check(context.Background()); rep.Status != "baseline" {
		t.Fatalf("want baseline, got %+v", rep)
	}
	if raw, _ := store.backend.LoadState(context.Background()); raw != nil {
		t.Fatalf("a deferred watcher must not save on its own, found %s", raw)
	}

	cfg, _ := ParseConfig([]byte(fmt.Sprintf(`{"keywords":["grant"],"sources":[{"name":"test","url":%q}]}`, srv.URL+"/finance")))
	Run(context.Background(), cfg, store, store.backend, RunOptions{Once: true, Logger: quiet})
	re, err := OpenStore(context.Background(), store.backend)
	if err != nil || len(re.src["test"].Seen) != 1 {
		t.Fatalf("want state saved at the end of the run, got %+v, %v", re.src["test"], err)
	}
}

func TestRunBudgetFromEnv(t *testing.T) {
	for _, c := range []struct {
		env  string
		want time.Duration
	}{
		{"", defaultRunBudget},
		{"35s", 35 * time.Second},
		{"10m", 10 * time.Minute},
		{"5s", defaultRunBudget},   // too short to do anything useful
		{"soon", defaultRunBudget}, // not a duration
	} {
		t.Setenv("GRANTWATCH_RUN_BUDGET", c.env)
		if got := runBudget(quiet); got != c.want {
			t.Errorf("GRANTWATCH_RUN_BUDGET=%q: got %v, want %v", c.env, got, c.want)
		}
	}
}

func TestAnalystRequestAndCutOffReply(t *testing.T) {
	var (
		mu    sync.Mutex
		got   map[string]any
		reply = `{"stop_reason":"end_turn","content":[{"type":"thinking","thinking":"","signature":"sig"},` +
			`{"type":"text","text":"{\"is_grant_release\":true,\"total_amount_inr\":2500000,\"grantee_count\":3}"}]}`
	)
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("x-api-key") != "k" || r.Header.Get("anthropic-version") != "2023-06-01" {
			http.Error(w, `{"error":"bad headers"}`, http.StatusUnauthorized)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		got = nil
		json.NewDecoder(r.Body).Decode(&got)
		io.WriteString(w, reply)
	}))
	defer api.Close()
	docs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		io.WriteString(w, "<p>Sanction order: release of Rs. 25 lakh to 3 institutions.</p>")
	}))
	defer docs.Close()

	cfg, _ := ParseConfig([]byte(`{"sources":[{"name":"x","url":"http://x"}]}`))
	a := &Analyst{apiKey: "k", model: cfg.Analyst.Model, version: "2023-06-01", effort: cfg.Analyst.Effort,
		endpoint: api.URL, maxBytes: 1 << 20, fetcher: NewFetcher("test", 3*time.Second), client: api.Client(), log: quiet}

	f := Finding{Kind: "grant", Ministry: "Ministry of Culture", Title: "Release of grant", URL: docs.URL + "/order"}
	a.Enrich(context.Background(), &f)
	if f.Analysis == nil || !f.Analysis.IsGrantRelease || f.Analysis.TotalINR != 2500000 || f.Analysis.GranteeCount != 3 {
		t.Fatalf("want the analysis parsed from the text block, got %+v", f.Analysis)
	}
	mu.Lock()
	oc, _ := got["output_config"].(map[string]any)
	if got["model"] != "claude-haiku-5-5" || got["max_tokens"] != float64(analystMaxTokens) || oc["effort"] != "low" {
		t.Fatalf("unexpected request body: %v", got)
	}
	// A reply cut off at max_tokens is half a JSON object: the alert goes
	// out without analysis rather than with a fragment.
	reply = `{"stop_reason":"max_tokens","content":[{"type":"text","text":"{\"is_grant_rel"}]}`
	mu.Unlock()
	f = Finding{Kind: "grant", Ministry: "Ministry of Culture", Title: "Release of grant", URL: docs.URL + "/order"}
	a.Enrich(context.Background(), &f)
	if f.Analysis != nil {
		t.Fatalf("a cut-off reply must leave no analysis, got %+v", f.Analysis)
	}
}

// ---------------------------------------------------------------- descriptions

type testObj struct {
	num    int
	dict   string
	stream []byte // nil for an object that is not a stream
}

// buildPDF assembles a minimal PDF. grantwatch finds objects by scanning the
// file, so no cross-reference table is needed.
func buildPDF(objs ...testObj) []byte {
	var b bytes.Buffer
	b.WriteString("%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
	for _, o := range objs {
		fmt.Fprintf(&b, "%d 0 obj\n", o.num)
		if o.stream == nil {
			b.WriteString(o.dict)
		} else {
			fmt.Fprintf(&b, "<< %s /Length %d >>\nstream\n", o.dict, len(o.stream))
			b.Write(o.stream)
			b.WriteString("\nendstream")
		}
		b.WriteString("\nendobj\n")
	}
	b.WriteString("trailer\n<< /Root 1 0 R >>\n%%EOF\n")
	return b.Bytes()
}

func deflate(s string) []byte {
	var b bytes.Buffer
	w := zlib.NewWriter(&b)
	io.WriteString(w, s)
	w.Close()
	return b.Bytes()
}

// simplePDF is a one-page PDF in a standard font, one line of text per argument.
func simplePDF(lines ...string) []byte {
	var c strings.Builder
	c.WriteString("BT /F1 12 Tf 72 760 Td\n")
	for i, ln := range lines {
		if i > 0 {
			c.WriteString("0 -16 Td\n")
		}
		fmt.Fprintf(&c, "(%s) Tj\n", strings.NewReplacer(`\`, `\\`, "(", `\(`, ")", `\)`).Replace(ln))
	}
	c.WriteString("ET")
	return buildPDF(
		testObj{num: 1, dict: "<< /Type /Catalog /Pages 2 0 R >>"},
		// Resources on the page tree node, inherited by the page.
		testObj{num: 2, dict: "<< /Type /Pages /Kids [3 0 R] /Count 1 /Resources << /Font << /F1 5 0 R >> >> >>"},
		testObj{num: 3, dict: "<< /Type /Page /Parent 2 0 R /Contents 4 0 R >>"},
		testObj{num: 4, stream: []byte(c.String())},
		testObj{num: 5, dict: "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"},
	)
}

// cidHex encodes s as two-byte character codes, the way Word writes text.
func cidHex(s string) string {
	var b strings.Builder
	b.WriteByte('<')
	for _, r := range s {
		fmt.Fprintf(&b, "%04X", r)
	}
	b.WriteByte('>')
	return b.String()
}

func TestPDFSubjectSimpleFont(t *testing.T) {
	pdf := simplePDF(
		"Government of India", "Ministry of Culture",
		"Subject: Release of grant-in-aid to State Akademis under the",
		"Kala Sanskriti Vikas Yojana for 2026-27 \x96 reg.", // \x96 is an en dash in WinAnsiEncoding
		"The undersigned is directed to convey the sanction of the President.",
	)
	want := "Release of grant-in-aid to State Akademis under the Kala Sanskriti Vikas Yojana for 2026-27"
	if got := describeDocument(pdf, "application/pdf"); got != want {
		t.Fatalf("got %q\nwant %q", got, want)
	}
}

// What Word produces: compressed content, a composite font with two-byte codes
// and a ToUnicode map, the font dictionary inside an object stream, kerning in
// TJ arrays, and the "Subject:" label drawn separately on the same baseline.
func TestPDFSubjectWordStyle(t *testing.T) {
	content := strings.Join([]string{
		"BT /F1 1 Tf 11 0 0 11 72 740 Tm " + cidHex("Government of India – Ministry of Culture") + " Tj ET",
		"BT /F1 1 Tf 11 0 0 11 72 700 Tm [" + cidHex("Subject:") + "] TJ ET",
		"BT /F1 1 Tf 11 0 0 11 130 700 Tm [" + cidHex("Closure of grant recommended to grantees") + "] TJ ET",
		"BT /F1 1 Tf 11 0 0 11 72 687 Tm [" + cidHex("selected under 45th Meeting") + " -300 " + cidHex("of CFPGS.") + "] TJ ET",
		"BT /F1 1 Tf 11 0 0 11 72 660 Tm " + cidHex("The undersigned is directed to refer to the subject cited above.") + " Tj ET",
	}, "\n")
	cmap := "/CIDInit /ProcSet findresource begin 12 dict begin begincmap\n" +
		"1 begincodespacerange <0000> <FFFF> endcodespacerange\n" +
		"1 beginbfchar <2013> <2013> endbfchar\n" +
		"1 beginbfrange <0020> <007E> <0020> endbfrange\n" +
		"endcmap CMapName currentdict /CMap defineresource pop end end"
	header := "5 0 "
	packed := header + "<< /Type /Font /Subtype /Type0 /BaseFont /Calibri /Encoding /Identity-H /ToUnicode 7 0 R >>"
	pdf := buildPDF(
		testObj{num: 1, dict: "<< /Type /Catalog /Pages 2 0 R >>"},
		testObj{num: 2, dict: "<< /Type /Pages /Kids [3 0 R] /Count 1 >>"},
		testObj{num: 3, dict: "<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>"},
		testObj{num: 4, dict: "/Filter /FlateDecode", stream: deflate(content)},
		testObj{num: 7, stream: []byte(cmap)},
		testObj{num: 8, dict: fmt.Sprintf("/Type /ObjStm /N 1 /First %d /Filter /FlateDecode", len(header)), stream: deflate(packed)},
	)
	if lines := pdfLines(pdf, 2); len(lines) == 0 || lines[0] != "Government of India – Ministry of Culture" {
		t.Fatalf("first line: %q", lines)
	}
	want := "Closure of grant recommended to grantees selected under 45th Meeting of CFPGS."
	if got := describeDocument(pdf, "application/pdf"); got != want {
		t.Fatalf("got %q\nwant %q", got, want)
	}
}

func TestPDFWithoutUsableSubject(t *testing.T) {
	scanned := buildPDF(
		testObj{num: 1, dict: "<< /Type /Catalog /Pages 2 0 R >>"},
		testObj{num: 2, dict: "<< /Type /Pages /Kids [3 0 R] /Count 1 >>"},
		testObj{num: 3, dict: "<< /Type /Page /Parent 2 0 R /Resources << /XObject << /Im1 5 0 R >> >> /Contents 4 0 R >>"},
		testObj{num: 4, stream: []byte("q 500 0 0 700 50 50 cm /Im1 Do Q")},
		testObj{num: 5, dict: "/Type /XObject /Subtype /Image /Width 1 /Height 1 /BitsPerComponent 8 /ColorSpace /DeviceGray /Filter /DCTDecode", stream: []byte{0xff, 0xd8, 0xff, 0xd9}},
	)
	for name, pdf := range map[string][]byte{
		"scanned page":       scanned,
		"misspelt by OCR":    simplePDF("Subjcct:- BLrclget E,stinrates clulin-u the fluancial year"),
		"garbled by OCR":     simplePDF("Subject: BLrclget E,stinrates ClLrltL IVlirr istry of Cultrre"),
		"no subject line":    simplePDF("CULTURAL FUNCTION AND PRODUCTION GRANT SCHEME", "Guidelines"),
		"not a section head": simplePDF("PART II", "Sub-section (ii) of the Gazette of India"),
		"malformed":          []byte("%PDF-1.4\n1 0 obj << /Type /Catalog /Pages 2 0 R\nstream\n\x00\x01"),
		"encrypted":          append(simplePDF("Subject: Release of grant"), []byte("\n<< /Encrypt 9 0 R >>")...),
	} {
		if got := describeDocument(pdf, "application/pdf"); got != "" {
			t.Errorf("%s: want no description, got %q", name, got)
		}
	}
}

func TestHTMLSummary(t *testing.T) {
	cases := []struct{ name, page, want string }{
		{"own summary",
			`<html><head><title>Release</title><meta property="og:description" content="The Ministry of Culture released &#8377;12 crore to 40 Akademis under KSVY."></head><body><p>x</p></body></html>`,
			"The Ministry of Culture released ₹12 crore to 40 Akademis under KSVY."},
		{"summary cut off by the site is completed from the page",
			`<html><head><meta property="og:description" content="The Ministry of Education today approved central assistance of Rs 410 crore for PM POSH"></head>
			<body><div>Ministry of Education</div><p>The Ministry of Education today approved central assistance of Rs&nbsp;410 crore for PM POSHAN in 12 States. The funds will be released in two instalments.</p></body></html>`,
			"The Ministry of Education today approved central assistance of Rs 410 crore for PM POSHAN in 12 States."},
		{"site-wide description falls back to the first real paragraph",
			`<html><head><title>Notice</title><meta name="description" content="Ministry of Culture"></head>
			<body><p>Home</p><p>Applications are invited from cultural organisations for the Building Grants scheme for the year 2026-27 until 31 January.</p></body></html>`,
			"Applications are invited from cultural organisations for the Building Grants scheme for the year 2026-27 until 31 January."},
		{"nothing to say", `<html><body><a href="/x">x</a></body></html>`, ""},
	}
	for _, c := range cases {
		if got := describeDocument([]byte(c.page), "text/html; charset=utf-8"); got != c.want {
			t.Errorf("%s:\n got %q\nwant %q", c.name, got, c.want)
		}
	}
}

func TestOneLine(t *testing.T) {
	s := "Funds released vide order No. 12/2026 dated 1.11.2026 to the State Government of Assam. The amount must be used within the year."
	if got, want := oneLine(s, descriptionMax), "Funds released vide order No. 12/2026 dated 1.11.2026 to the State Government of Assam."; got != want {
		t.Errorf("sentence cut: got %q", got)
	}
	long := strings.Repeat("grant ", 60)
	if got := oneLine(long, 50); len([]rune(got)) > 51 || !strings.HasSuffix(got, "…") {
		t.Errorf("length cut: got %q", got)
	}
}

func TestFormatMessageShowsDescription(t *testing.T) {
	msg := FormatMessage([]Finding{{Kind: "grant", Source: "culture-cfpg", Ministry: "Ministry of Culture",
		Title: "Closure45thmeetingcases", URL: "https://culture.gov.in/files/c.pdf",
		Description: "Closure of grant recommended to grantees selected under 45th Meeting of CFPGS."}}, time.Now())
	if !strings.Contains(msg, "https://culture.gov.in/files/c.pdf\n  Closure of grant recommended to grantees selected under 45th Meeting of CFPGS.") {
		t.Fatalf("description missing or misplaced:\n%s", msg)
	}
	same := FormatMessage([]Finding{{Kind: "grant", Title: "Annual Report", URL: "https://x/a.pdf", Description: "Annual report"}}, time.Now())
	if strings.Count(strings.ToLower(same), "annual report") != 1 {
		t.Fatalf("a description that repeats the title should be left out:\n%s", same)
	}
}

// A composite font without a ToUnicode map draws glyph numbers, not letters:
// reading them as text would produce gibberish, so nothing must come out.
func TestPDFCompositeFontWithoutMap(t *testing.T) {
	pdf := buildPDF(
		testObj{num: 1, dict: "<< /Type /Catalog /Pages 2 0 R >>"},
		testObj{num: 2, dict: "<< /Type /Pages /Kids [3 0 R] /Count 1 >>"},
		testObj{num: 3, dict: "<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>"},
		testObj{num: 4, stream: []byte("BT /F1 12 Tf 72 700 Td " + cidHex("Subject: Release of grant to Sahitya Akademi") + " Tj ET")},
		testObj{num: 5, dict: "<< /Type /Font /Subtype /Type0 /BaseFont /Mangal /Encoding /Identity-H >>"},
	)
	if lines := pdfLines(pdf, 2); len(lines) != 0 {
		t.Fatalf("want no text from unmapped glyph codes, got %q", lines)
	}
}

// ---------------------------------------------------------------- PM POSHAN PAB pages

// The PM POSHAN pages, as published: a year dropdown that navigates in
// JavaScript, one identically titled minutes link per State, and labels split
// across links ("(State" & "District )").
func TestExtractLinksDropdownsAndTitles(t *testing.T) {
	base, _ := url.Parse("https://pmposhan.education.gov.in/PAB_PM_POSHAN.html")
	page := `<script type="text/javascript">
	function fun1() { var dd = document.getElementById("ddl2");
	  if (dd.selectedIndex == 1) { window.location="PAB 2026-2027.html" }
	  else if (dd.selectedIndex == 2) { window.location = 'PAB 2025-2026.html'; }
	  else { location.href = "https://www.google.com/" } }
	</script>
	<a href="Files/PAB/PAB-2026-27/Formats/State-Write_up_2026-27.docx">(State</a> &amp;
	<a href="Files/PAB/PAB-2026-27/Formats/District-Write_up_2026-27.docx">District )</a>
	<a href="Files/PAB/PAB-2026-27/Minutes-PAB-2026-27/Bihar.pdf" title="Minutes of the Meeting of PAB : 2026-27"><img src="pdf.png"></a>
	<a href="Files/PAB/PAB-2026-27/Minutes-PAB-2026-27/Kerala_PAB Minutes_FY 2026-27.pdf" title="Minutes of the Meeting of PAB : 2026-27"><img src="pdf.png"></a>`

	got := map[string]string{}
	for _, it := range ExtractLinks([]byte(page), base, true) {
		got[strings.TrimPrefix(it.URL, "https://pmposhan.education.gov.in/")] = it.Title
	}
	want := map[string]string{
		"PAB%202026-2027.html": "PAB 2026 2027", // found in the dropdown script
		"PAB%202025-2026.html": "PAB 2025 2026",
		"Files/PAB/PAB-2026-27/Formats/State-Write_up_2026-27.docx":                       "State Write up 2026 27",
		"Files/PAB/PAB-2026-27/Formats/District-Write_up_2026-27.docx":                    "District Write up 2026 27",
		"Files/PAB/PAB-2026-27/Minutes-PAB-2026-27/Bihar.pdf":                             "Minutes of the Meeting of PAB : 2026-27 – Bihar",
		"Files/PAB/PAB-2026-27/Minutes-PAB-2026-27/Kerala_PAB%20Minutes_FY%202026-27.pdf": "Minutes of the Meeting of PAB : 2026-27 – Kerala PAB Minutes FY 2026 27",
	}
	if len(got) != len(want) { // the off-site location.href must be ignored
		t.Fatalf("got %d links, want %d: %#v", len(got), len(want), got)
	}
	for u, title := range want {
		if got[u] != title {
			t.Errorf("%s: title %q, want %q", u, got[u], title)
		}
	}
}

func TestDedupeFindingsAcrossPages(t *testing.T) {
	doc := "https://pmposhan.education.gov.in/Files/PAB/PAB-2026-27/Formats/PAB%20DO%20dated%2016.04.2026.pdf"
	out := dedupe([]Finding{
		{Kind: "grant", Source: "moe-pm-poshan-pab-main", URL: doc},
		{Kind: "grant", Source: "moe-pm-poshan-pab-2026-27", URL: doc}, // the same file, linked from the year page
		{Kind: "grant", Source: "moe-pm-poshan-pab-2026-27", URL: "https://pmposhan.education.gov.in/Files/x/Bihar.pdf"},
		{Kind: "health", Source: "a", URL: "https://x"},
		{Kind: "health", Source: "b", URL: "https://x"}, // health warnings are never merged
	})
	if len(out) != 4 || out[0].Source != "moe-pm-poshan-pab-main" {
		t.Fatalf("want the repeated document dropped once, got %+v", out)
	}
}

func TestISTTimes(t *testing.T) {
	at := time.Date(2026, 11, 28, 12, 24, 17, 0, time.UTC)
	if got := istTime(at); got != "28 Nov 2026, 05:54 PM IST" {
		t.Errorf("istTime: %q", got)
	}
	for in, want := range map[string]string{
		"Fri, 28 Nov 2026 11:25:00 GMT":   "28 Nov 2026, 04:55 PM IST", // RSS pubDate, as PIB sends it
		"Fri, 28 Nov 2026 16:55:00 +0530": "28 Nov 2026, 04:55 PM IST",
		"28.11.2026":                      "28.11.2026", // not a recognised date: left as written
	} {
		if got := istDate(in); got != want {
			t.Errorf("istDate(%q) = %q, want %q", in, got, want)
		}
	}
	if istTime(time.Time{}) != "" {
		t.Error("a zero time should print as empty")
	}
}

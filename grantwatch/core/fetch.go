package core

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

type Response struct {
	Status       int
	Body         []byte
	ETag         string
	LastModified string
	ContentType  string
	FinalURL     string // after redirects; used to resolve relative links
}

// Fetcher is shared by every agent.
type Fetcher struct {
	userAgent string
	secure    *http.Client
	insecure  *http.Client
}

type getOpts struct {
	insecure      bool
	etag, lastMod string
	maxBytes      int64
	attempts      int
}

var errTooLarge = errors.New("response exceeds size limit")

func NewFetcher(userAgent string, timeout time.Duration) *Fetcher {
	return newFetcher(userAgent, timeout, nil)
}

// newFetcher takes custom roots for tests; nil means the system trust store.
func newFetcher(userAgent string, timeout time.Duration, roots *x509.CertPool) *Fetcher {
	v := &chainVerifier{
		roots: roots,
		aia:   &http.Client{Timeout: 10 * time.Second},
		cache: map[string]*x509.Certificate{},
	}
	insecureTr := http.DefaultTransport.(*http.Transport).Clone()
	insecureTr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} // opt-in per source only
	return &Fetcher{
		userAgent: userAgent,
		secure:    &http.Client{Timeout: timeout, Transport: v.transport()},
		insecure:  &http.Client{Timeout: timeout, Transport: insecureTr},
	}
}

// Get fetches url with conditional-request headers and retries transient
// failures (network errors, 5xx, 429) twice with backoff.
func (f *Fetcher) Get(ctx context.Context, url string, insecure bool, etag, lastMod string, maxBytes int64) (*Response, error) {
	return f.fetch(ctx, url, getOpts{insecure: insecure, etag: etag, lastMod: lastMod, maxBytes: maxBytes, attempts: 3})
}

func (f *Fetcher) fetch(ctx context.Context, url string, o getOpts) (*Response, error) {
	if o.attempts < 1 {
		o.attempts = 1
	}
	var lastErr error
	for attempt := 0; attempt < o.attempts; attempt++ {
		if attempt > 0 && !sleepCtx(ctx, time.Duration(attempt*attempt)*5*time.Second) { // 5s, then 20s
			return nil, ctx.Err()
		}
		resp, err := f.do(ctx, url, o)
		switch {
		case err == nil && resp.Status < 500 && resp.Status != http.StatusTooManyRequests:
			return resp, nil
		case err == nil:
			lastErr = nil
			if attempt == o.attempts-1 {
				return resp, nil // let the caller see the final status code
			}
		case errors.Is(err, errTooLarge) || ctx.Err() != nil:
			return nil, err
		default:
			lastErr = err
		}
	}
	return nil, lastErr
}

func (f *Fetcher) do(ctx context.Context, url string, o getOpts) (*Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", f.userAgent)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/rss+xml,application/xml;q=0.9,application/pdf;q=0.9,*/*;q=0.8")
	req.Header.Set("Accept-Language", "en-IN,en;q=0.9,hi;q=0.8")
	if o.etag != "" {
		req.Header.Set("If-None-Match", o.etag)
	}
	if o.lastMod != "" {
		req.Header.Set("If-Modified-Since", o.lastMod)
	}

	client := f.secure
	if o.insecure {
		client = f.insecure
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, o.maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > o.maxBytes {
		return nil, fmt.Errorf("%w (%d MB)", errTooLarge, o.maxBytes>>20)
	}
	return &Response{
		Status:       resp.StatusCode,
		Body:         body,
		ETag:         resp.Header.Get("ETag"),
		LastModified: resp.Header.Get("Last-Modified"),
		ContentType:  resp.Header.Get("Content-Type"),
		FinalURL:     resp.Request.URL.String(),
	}, nil
}

// chainVerifier does full certificate verification, plus what browsers do and
// Go does not: when a server omits an intermediate certificate, or sends one
// from an unrelated chain (both common on gov.in servers), download the right
// one from the URL in the certificate's "Authority Information Access" field
// and retry. Nothing is ever trusted that does not chain to a real root, and
// hostnames are always checked.
type chainVerifier struct {
	roots *x509.CertPool
	aia   *http.Client
	mu    sync.Mutex
	cache map[string]*x509.Certificate
}

func (v *chainVerifier) transport() *http.Transport {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.MaxIdleConnsPerHost = 2
	tr.ForceAttemptHTTP2 = false
	// Used only when a proxy is configured; the dialer below covers direct connections.
	tr.TLSClientConfig = &tls.Config{
		InsecureSkipVerify: true, // replaced by the full verification in VerifyConnection
		VerifyConnection: func(cs tls.ConnectionState) error {
			if cs.ServerName == "" {
				return errors.New("tls: refusing connection without a server name")
			}
			return v.verify(cs.PeerCertificates, cs.ServerName)
		},
	}
	dialer := &net.Dialer{Timeout: 20 * time.Second, KeepAlive: 30 * time.Second}
	tr.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		cfg := &tls.Config{
			ServerName:         host,
			NextProtos:         []string{"http/1.1"},
			InsecureSkipVerify: true, // replaced by the full verification in VerifyConnection
			VerifyConnection: func(cs tls.ConnectionState) error {
				return v.verify(cs.PeerCertificates, host)
			},
		}
		return (&tls.Dialer{NetDialer: dialer, Config: cfg}).DialContext(ctx, network, addr)
	}
	return tr
}

func (v *chainVerifier) verify(certs []*x509.Certificate, host string) error {
	if len(certs) == 0 {
		return errors.New("tls: server sent no certificate")
	}
	leaf := certs[0]
	pool := x509.NewCertPool()
	for _, c := range certs[1:] {
		pool.AddCert(c)
	}
	opts := x509.VerifyOptions{DNSName: host, Roots: v.roots, Intermediates: pool}
	_, err := leaf.Verify(opts)
	var unknown x509.UnknownAuthorityError
	if err == nil || !errors.As(err, &unknown) {
		return err
	}
	next := chainTop(leaf, certs[1:])
	for depth := 0; depth < 4; depth++ {
		issuer, ferr := v.issuerOf(next)
		if ferr != nil {
			return fmt.Errorf("%w (and fetching the missing intermediate failed: %v)", err, ferr)
		}
		pool.AddCert(issuer)
		if _, err = leaf.Verify(opts); err == nil || !errors.As(err, &unknown) {
			return err
		}
		next = issuer
	}
	return err
}

// chainTop follows issuer links up from the leaf through the certificates the
// server sent, and returns the highest one that genuinely links. That is where
// the gap in the chain starts. It is not always the last certificate sent:
// culture.gov.in, for one, sends an intermediate from an unrelated chain.
func chainTop(leaf *x509.Certificate, sent []*x509.Certificate) *x509.Certificate {
	top := leaf
	for range sent { // every step moves up one certificate, so this bounds the walk
		var parent *x509.Certificate
		for _, c := range sent {
			if c != top && bytes.Equal(c.RawSubject, top.RawIssuer) && top.CheckSignatureFrom(c) == nil {
				parent = c
				break
			}
		}
		if parent == nil {
			break
		}
		top = parent
	}
	return top
}

func (v *chainVerifier) issuerOf(c *x509.Certificate) (*x509.Certificate, error) {
	for _, u := range c.IssuingCertificateURL {
		if !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
			continue
		}
		v.mu.Lock()
		cached := v.cache[u]
		v.mu.Unlock()
		if cached != nil {
			return cached, nil
		}
		resp, err := v.aia.Get(u)
		if err != nil {
			continue
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		if err != nil || resp.StatusCode != http.StatusOK {
			continue
		}
		cert, err := parseCertificate(body)
		if err != nil {
			continue
		}
		v.mu.Lock()
		v.cache[u] = cert
		v.mu.Unlock()
		return cert, nil
	}
	return nil, errors.New("certificate names no reachable issuer URL")
}

func parseCertificate(b []byte) (*x509.Certificate, error) {
	if block, _ := pem.Decode(b); block != nil {
		b = block.Bytes
	}
	return x509.ParseCertificate(b)
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}

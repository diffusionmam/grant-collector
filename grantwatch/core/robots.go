package core

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// robots.txt is how a site states which automated access it permits. Every
// source is checked against it once a day: a Disallow stops polling and
// raises a health alert, instead of quietly ignoring the site's choice.

type robotsRule struct {
	allow   bool
	pattern string
	re      *regexp.Regexp
}

type robotsRules []robotsRule

func parseRobots(body []byte, token string) robotsRules {
	type group struct {
		agents []string
		rules  robotsRules
	}
	var groups []*group
	var cur *group
	lastWasAgent := false

	for _, line := range strings.Split(string(body), "\n") {
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		key, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		val = strings.TrimSpace(val)
		switch key {
		case "user-agent":
			if cur == nil || !lastWasAgent {
				cur = &group{}
				groups = append(groups, cur)
			}
			cur.agents = append(cur.agents, strings.ToLower(val))
			lastWasAgent = true
		case "allow", "disallow":
			lastWasAgent = false
			if cur != nil && val != "" {
				cur.rules = append(cur.rules, robotsRule{allow: key == "allow", pattern: val, re: robotsPattern(val)})
			}
		default:
			lastWasAgent = false
		}
	}

	token = strings.ToLower(token)
	var specific, star robotsRules
	for _, g := range groups {
		for _, a := range g.agents {
			switch a {
			case token:
				specific = append(specific, g.rules...)
			case "*":
				star = append(star, g.rules...)
			}
		}
	}
	if specific != nil {
		return specific
	}
	return star
}

// allowed applies the longest matching rule; Allow wins a tie.
func (r robotsRules) allowed(path string) bool {
	best, allow := -1, true
	for _, rule := range r {
		if !rule.re.MatchString(path) {
			continue
		}
		if n := len(rule.pattern); n > best || (n == best && rule.allow) {
			best, allow = n, rule.allow
		}
	}
	return allow
}

func robotsPattern(p string) *regexp.Regexp {
	anchored := strings.HasSuffix(p, "$")
	parts := strings.Split(strings.TrimSuffix(p, "$"), "*")
	for i := range parts {
		parts[i] = regexp.QuoteMeta(parts[i])
	}
	expr := "^" + strings.Join(parts, ".*")
	if anchored {
		expr += "$"
	}
	return regexp.MustCompile(expr)
}

// robotsCheck reports whether pageURL may be fetched. A missing or
// unreachable robots.txt counts as permission, as is standard; only an
// explicit Disallow blocks.
func (f *Fetcher) robotsCheck(ctx context.Context, pageURL string, insecure bool) (allowed bool, note string) {
	u, err := url.Parse(pageURL)
	if err != nil {
		return true, "unparseable URL"
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	resp, err := f.fetch(ctx, u.Scheme+"://"+u.Host+"/robots.txt", getOpts{insecure: insecure, maxBytes: 512 << 10, attempts: 1})
	switch {
	case err != nil:
		return true, "robots.txt unreachable"
	case resp.Status >= 400:
		return true, fmt.Sprintf("no robots.txt (HTTP %d)", resp.Status)
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	if u.RawQuery != "" {
		path += "?" + u.RawQuery
	}
	if parseRobots(resp.Body, ProductToken).allowed(path) {
		return true, "allowed by robots.txt"
	}
	return false, "robots.txt disallows " + path
}

package core

import (
	"bytes"
	"encoding/xml"
	"html"
	"io"
	"net/url"
	"path"
	"regexp"
	"strings"
)

// Item is one link found on a watched page or feed.
type Item struct {
	URL   string `json:"url"`
	Title string `json:"title"`
	Date  string `json:"date,omitempty"`
}

var (
	noiseRe     = regexp.MustCompile(`(?is)<script\b.*?</script\s*>|<style\b.*?</style\s*>|<!--.*?-->`)
	anchorRe    = regexp.MustCompile(`(?is)<a\b([^>]*)>(.*?)</a\s*>`)
	hrefRe      = regexp.MustCompile(`(?is)\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))`)
	titleAttrRe = regexp.MustCompile(`(?is)\btitle\s*=\s*(?:"([^"]*)"|'([^']*)')`)
	tagRe       = regexp.MustCompile(`(?s)<[^>]*>`)
	spaceRe     = regexp.MustCompile(`\s+`)
	// gov.in Drupal sites append accessibility text like
	// "PDF file that opens in a new Window (21.96 KB)" to link labels.
	boilerplateRe = regexp.MustCompile(`(?i)(pdf|docx?|xlsx?|external website)?\s*(file\s+)?that opens in a new window|\(\s*[\d.,]+\s*[kmg]b\s*\)`)
	urlWordsRepl  = strings.NewReplacer("_", " ", "-", " ", "/", " ", ".", " ", "+", " ")
)

// genericLabels are link texts that say nothing about the document, such as
// the "View" buttons on culture.gov.in's scheme pages. For these, the link's
// title attribute or file name makes a far better alert title.
var genericLabels = map[string]bool{
	"view": true, "view file": true, "download": true, "click here": true, "here": true,
	"pdf": true, "read more": true, "more": true, "open": true, "details": true, "link": true,
	"देखें": true, "डाउनलोड": true, "डाउनलोड करें": true, "यहाँ क्लिक करें": true,
}

func isGenericLabel(s string) bool { return genericLabels[strings.ToLower(strings.TrimSpace(s))] }

// ExtractLinks returns every followable link on an HTML page, de-duplicated by URL.
// It uses regexes rather than a DOM parser to stay dependency-free; that is
// enough for the server-rendered listing pages these ministries publish.
func ExtractLinks(body []byte, base *url.URL, sameHostOnly bool) []Item {
	var items []Item
	index := map[string]int{}
	add := func(href, title string) {
		abs, ok := resolve(base, html.UnescapeString(strings.TrimSpace(href)))
		if !ok || (sameHostOnly && !sameSite(abs, base)) {
			return
		}
		// No label, or a fragment of one like "(State": the file name says more.
		if title == "" || strings.Count(title, "(") != strings.Count(title, ")") {
			title = fileTitle(abs)
		}
		key := abs.String()
		if i, dup := index[key]; dup {
			if len(title) > len(items[i].Title) {
				items[i].Title = title
			}
			return
		}
		index[key] = len(items)
		items = append(items, Item{URL: key, Title: title})
	}

	doc := noiseRe.ReplaceAllString(string(body), " ")
	for _, m := range anchorRe.FindAllStringSubmatch(doc, -1) {
		attrs, inner := m[1], m[2]
		hm := hrefRe.FindStringSubmatch(attrs)
		if hm == nil {
			continue
		}
		title := cleanText(inner)
		if isGenericLabel(title) {
			title = ""
		}
		if title == "" {
			if tm := titleAttrRe.FindStringSubmatch(attrs); tm != nil {
				if attr := cleanText(firstGroup(tm)); !isGenericLabel(attr) {
					title = attr
				}
			}
		}
		add(firstGroup(hm), title)
	}
	// Pages that link through a JavaScript dropdown, like the PM POSHAN minutes
	// selector, which runs window.location = "PAB 2026-2027.html".
	for _, s := range scriptBodyRe.FindAllStringSubmatch(string(body), -1) {
		for _, m := range jsNavRe.FindAllStringSubmatch(s[1], -1) {
			add(m[1]+m[2], "")
		}
	}
	disambiguate(items)
	return items
}

var (
	scriptBodyRe = regexp.MustCompile(`(?is)<script\b[^>]*>(.*?)</script\s*>`)
	jsNavRe      = regexp.MustCompile(`(?i)\blocation(?:\.href)?\s*=\s*["']([^"']+)["']|\blocation\.(?:assign|replace)\(\s*["']([^"']+)["']`)
)

// disambiguate adds the file name to links that share a title, such as the
// one "Minutes of the Meeting of PAB : 2026-27" link per State, so that alerts
// can tell them apart.
func disambiguate(items []Item) {
	count := map[string]int{}
	for _, it := range items {
		count[strings.ToLower(it.Title)]++
	}
	for i, it := range items {
		if count[strings.ToLower(it.Title)] < 2 {
			continue
		}
		u, err := url.Parse(it.URL)
		if err != nil {
			continue
		}
		ft := fileTitle(u)
		if ft == "" || strings.Contains(ft, "://") || strings.Contains(strings.ToLower(it.Title), strings.ToLower(ft)) {
			continue
		}
		items[i].Title = it.Title + " – " + ft
	}
}

// ParseRSS reads an RSS 2.0 feed.
func ParseRSS(body []byte, base *url.URL) ([]Item, error) {
	var feed struct {
		Items []struct {
			Title   string `xml:"title"`
			Link    string `xml:"link"`
			GUID    string `xml:"guid"`
			PubDate string `xml:"pubDate"`
		} `xml:"channel>item"`
	}
	body = bytes.TrimSpace(bytes.TrimPrefix(body, []byte("\xef\xbb\xbf")))
	dec := xml.NewDecoder(bytes.NewReader(body))
	dec.Strict = false
	dec.CharsetReader = func(_ string, r io.Reader) (io.Reader, error) { return r, nil }
	if err := dec.Decode(&feed); err != nil {
		return nil, err
	}

	items := make([]Item, 0, len(feed.Items))
	for _, it := range feed.Items {
		link := strings.TrimSpace(it.Link)
		if link == "" {
			link = strings.TrimSpace(it.GUID)
		}
		abs, ok := resolve(base, link)
		if !ok {
			continue
		}
		items = append(items, Item{URL: abs.String(), Title: cleanText(it.Title), Date: strings.TrimSpace(it.PubDate)})
	}
	return items, nil
}

// matchesAny reports whether any word appears in the item's title or URL path.
// The path matters because gov.in file names often carry the meaning
// (e.g. ".../CFPGSanctionOrders/45th_Meeting_1st_installment.pdf").
func matchesAny(it Item, words []string) bool {
	hay := strings.ToLower(it.Title + " " + urlWords(it.URL))
	for _, w := range words {
		w = strings.ToLower(strings.TrimSpace(w))
		if w != "" && strings.Contains(hay, w) {
			return true
		}
	}
	return false
}

// canonicalKey identifies a link regardless of http/https or a www. prefix,
// both of which gov.in pages mix freely.
func canonicalKey(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	host := strings.TrimPrefix(strings.ToLower(u.Hostname()), "www.")
	k := host + u.EscapedPath()
	if u.RawQuery != "" {
		k += "?" + u.RawQuery
	}
	return k
}

func resolve(base *url.URL, href string) (*url.URL, bool) {
	if href == "" || strings.HasPrefix(href, "#") {
		return nil, false
	}
	lower := strings.ToLower(href)
	for _, p := range []string{"javascript:", "mailto:", "tel:", "data:"} {
		if strings.HasPrefix(lower, p) {
			return nil, false
		}
	}
	ref, err := url.Parse(href)
	if err != nil {
		return nil, false
	}
	abs := base.ResolveReference(ref)
	if abs.Scheme != "http" && abs.Scheme != "https" {
		return nil, false
	}
	abs.Fragment = ""
	return abs, true
}

func sameSite(a, b *url.URL) bool {
	trim := func(u *url.URL) string { return strings.TrimPrefix(strings.ToLower(u.Hostname()), "www.") }
	return trim(a) == trim(b)
}

func cleanText(s string) string {
	s = tagRe.ReplaceAllString(s, " ")
	s = html.UnescapeString(s)
	s = boilerplateRe.ReplaceAllString(s, " ")
	return strings.TrimSpace(spaceRe.ReplaceAllString(s, " "))
}

func pageText(body []byte) string {
	s := noiseRe.ReplaceAllString(string(body), " ")
	s = html.UnescapeString(tagRe.ReplaceAllString(s, " "))
	return strings.TrimSpace(spaceRe.ReplaceAllString(s, " "))
}

func fileTitle(u *url.URL) string {
	name := path.Base(u.Path)
	name = strings.TrimSuffix(name, path.Ext(name))
	if name == "." || name == "/" {
		return u.String()
	}
	return strings.TrimSpace(urlWordsRepl.Replace(name))
}

func urlWords(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return urlWordsRepl.Replace(u.Path)
}

func firstGroup(m []string) string {
	for _, g := range m[1:] {
		if g != "" {
			return g
		}
	}
	return ""
}

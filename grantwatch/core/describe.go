package core

import (
	"bytes"
	"context"
	"html"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"time"
	"unicode"
)

// A one-line description of each new document, made without any AI service.
// Web pages (PIB releases, notice pages) carry their own summary in a
// description tag. Government orders and notices state their purpose in a
// "Subject:" line, which is read from the PDF itself. Scanned PDFs contain
// only images, so they get no description and keep the ministry's title.

const (
	descriptionMax  = 220              // runes
	describeMinTime = 15 * time.Second // least time a run needs left to download a document
	describeTimeout = 45 * time.Second // per document, retries included
)

// fetchDocument downloads a finding's document, or returns nil when the run
// is nearly out of time or the download fails.
func fetchDocument(ctx context.Context, fetcher *Fetcher, f *Finding, maxBytes int64, log *slog.Logger) *Response {
	if f.Kind != "grant" || f.URL == "" {
		return nil
	}
	if dl, ok := ctx.Deadline(); ok && time.Until(dl) < describeMinTime {
		log.Info("not describing document: too little time left in this run", "url", f.URL)
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, describeTimeout)
	defer cancel()
	resp, err := fetcher.Get(ctx, f.URL, f.insecureTLS, "", "", maxBytes)
	if err != nil {
		log.Warn("could not download document", "url", f.URL, "err", err)
		return nil
	}
	if resp.Status != http.StatusOK {
		log.Warn("could not download document", "url", f.URL, "status", resp.Status)
		return nil
	}
	return resp
}

// describeDocument returns a one-line description of a downloaded document,
// or "" when it offers none.
func describeDocument(body []byte, contentType string) string {
	head := body
	if len(head) > 1024 {
		head = head[:1024]
	}
	switch {
	case bytes.Contains(head, []byte("%PDF-")) || strings.Contains(contentType, "pdf"):
		return pdfSubject(body)
	case strings.Contains(contentType, "html") || bytes.Contains(bytes.ToLower(head), []byte("<html")):
		return htmlSummary(body)
	}
	return ""
}

// ---------------------------------------------------------------- PDF orders and notices

var (
	// "Subject:", "Sub.:-", "Subject -" and the Hindi "विषय:", but not "Sub-section".
	subjectRe = regexp.MustCompile(`(?i)^\s*(?:subject|sub\.?|विषय)\s*(?::\s*[-–—]?|[-–—]+\s)\s*(.*)$`)
	// Lines that begin the body of a letter, ending a subject that wraps. A
	// wrapped subject continues in lower case or with a name; the body starts
	// a new sentence ("The National Culture Fund invited…", "It has been…").
	letterBodyRe = regexp.MustCompile(`^(?:(?i:sir|madam|dear|the undersigned|i am directed|i am to|with reference|in continuation|in pursuance|in accordance|kindly|please|reference|ref)\b|(?:The|This|These|It|We|I|As per|As you|In view)\s|\d+[.)]\s|\(?[ivx]+\)\s|महोदय)`)
	regSuffixRe  = regexp.MustCompile(`(?i)[\s,.\-–—]*\b(?:reg|regarding)[\s.\-–—]*$`)
)

// pdfSubject returns the "Subject:" line of a PDF order or notice.
func pdfSubject(data []byte) string {
	lines := pdfLines(data, 2)
	for i, ln := range lines {
		m := subjectRe.FindStringSubmatch(ln)
		if m == nil {
			continue
		}
		var parts []string
		if s := strings.TrimSpace(m[1]); s != "" {
			parts = append(parts, s)
		}
		for j := i + 1; j < len(lines) && j <= i+3; j++ { // a subject wraps over at most a few lines
			sofar := strings.Join(parts, " ")
			if len([]rune(sofar)) > descriptionMax || (strings.HasSuffix(sofar, ".") && !endsWithAbbrev(sofar)) {
				break
			}
			next := strings.TrimSpace(lines[j])
			if letterBodyRe.MatchString(next) {
				break
			}
			parts = append(parts, next)
		}
		s := strings.TrimSpace(regSuffixRe.ReplaceAllString(strings.Join(parts, " "), ""))
		if !readable(s) {
			return "" // a badly OCR'd scan: better no description than gibberish
		}
		return oneLine(s, descriptionMax)
	}
	return ""
}

// readable rejects text recovered from a badly OCR'd scan, such as
// "BLrclget E,stinrates clulin-u the fluancial year".
func readable(s string) bool {
	words := strings.Fields(s)
	if len(words) < 3 || len([]rune(s)) < 15 {
		return false
	}
	letters, others, garbled := 0, 0, 0
	for _, w := range words {
		if garbledWord(w) {
			garbled++
		}
		for _, r := range w {
			if unicode.IsLetter(r) || unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Mc, r) {
				letters++
			} else {
				others++
			}
		}
	}
	return garbled*4 <= len(words) && letters >= 2*others
}

func garbledWord(w string) bool {
	rs := []rune(strings.Trim(w, `.,;:()[]"'“”‘’-–—`))
	for i := 1; i < len(rs); i++ {
		a, b := rs[i-1], rs[i]
		switch {
		case unicode.IsLower(a) && unicode.IsUpper(b): // "ClLrltL"
			return true
		case unicode.IsLetter(a) && (b == ',' || b == ';' || unicode.IsDigit(b)) &&
			i+1 < len(rs) && unicode.IsLetter(rs[i+1]): // "E,stinrates", "No.l8a"
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------- web pages

var (
	metaTagRe = regexp.MustCompile(`(?is)<meta\b[^>]*>`)
	attrRe    = regexp.MustCompile(`(?is)\b(name|property|content)\s*=\s*(?:"([^"]*)"|'([^']*)')`)
	paraRe    = regexp.MustCompile(`(?is)<p\b[^>]*>(.*?)</p\s*>`)
	titleRe   = regexp.MustCompile(`(?is)<title\b[^>]*>(.*?)</title\s*>`)
)

// htmlSummary returns a page's own summary (its description meta tag, as on
// PIB releases), or else its first substantial paragraph.
func htmlSummary(body []byte) string {
	doc := noiseRe.ReplaceAllString(string(body), " ")
	title := ""
	if m := titleRe.FindStringSubmatch(doc); m != nil {
		title = cleanText(m[1])
	}
	found := map[string]string{}
	for _, tag := range metaTagRe.FindAllString(doc, -1) {
		var key, content string
		for _, a := range attrRe.FindAllStringSubmatch(tag, -1) {
			switch strings.ToLower(a[1]) {
			case "name", "property":
				key = strings.ToLower(a[2] + a[3])
			case "content":
				content = a[2] + a[3]
			}
		}
		if _, seen := found[key]; !seen && key != "" {
			found[key] = cleanText(html.UnescapeString(content))
		}
	}
	for _, k := range []string{"og:description", "description", "twitter:description"} {
		s := found[k]
		// A short or title-only description is usually the same for every page of the site.
		if len([]rune(s)) < 40 || strings.EqualFold(s, title) {
			continue
		}
		if !endsSentence(s) { // cut off by the site, as PIB's are: complete it from the page
			if full := fromPageText(s, pageText(body)); full != "" {
				return oneLine(full, descriptionMax)
			}
			if i := strings.LastIndexByte(s, ' '); i > 0 {
				s = strings.TrimRight(s[:i], " ,;:-–—") + "…" // drop the partial last word
			}
		}
		return oneLine(s, descriptionMax)
	}
	for _, m := range paraRe.FindAllStringSubmatch(doc, 60) {
		if s := cleanText(m[1]); len([]rune(s)) >= 80 && readable(s) {
			return oneLine(s, descriptionMax)
		}
	}
	return ""
}

func endsSentence(s string) bool {
	rs := []rune(strings.TrimSpace(s))
	return len(rs) > 0 && strings.ContainsRune(".।!?\"”’)…", rs[len(rs)-1])
}

// fromPageText finds where a summary starts in the page's visible text and
// returns the text from there on. It compares letters and digits only, so
// differences in spacing, punctuation and entities between the summary tag
// and the page body do not matter.
func fromPageText(summary, text string) string {
	key := []rune(letterKey(summary))
	if len(key) > 30 {
		key = key[:30]
	}
	if len(key) < 15 {
		return ""
	}
	var norm []rune
	var at []int // byte offset in text of each rune in norm
	for i, r := range text {
		if keyRune(r) {
			norm = append(norm, unicode.ToLower(r))
			at = append(at, i)
		}
	}
	for i := 0; i+len(key) <= len(norm); i++ {
		if string(norm[i:i+len(key)]) == string(key) {
			return text[at[i]:]
		}
	}
	return ""
}

func keyRune(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Mc, r)
}

func letterKey(s string) string {
	var b strings.Builder
	for _, r := range s {
		if keyRune(r) {
			b.WriteRune(unicode.ToLower(r))
		}
	}
	return b.String()
}

// ---------------------------------------------------------------- shared

// spaceBeforePunctRe matches the stray space some pages put before punctuation: "आयुक्त , वस्त्र".
var spaceBeforePunctRe = regexp.MustCompile(`\s+([,.;:।!?)])`)

var abbrevs = map[string]bool{
	"no": true, "nos": true, "govt": true, "dr": true, "sh": true, "shri": true, "smt": true, "kum": true,
	"rs": true, "mr": true, "ms": true, "st": true, "dept": true, "viz": true, "vol": true, "sr": true,
	"jr": true, "ltd": true, "pvt": true, "co": true, "dt": true, "dtd": true, "ref": true,
}

// endsWithAbbrev reports whether s ends in an abbreviation like "No." or "Govt.",
// whose full stop does not end the sentence.
func endsWithAbbrev(s string) bool {
	rs := []rune(s)
	return len(rs) > 0 && rs[len(rs)-1] == '.' && abbrevBefore(rs, len(rs)-1)
}

func abbrevBefore(rs []rune, i int) bool {
	j := i
	for j > 0 && unicode.IsLetter(rs[j-1]) {
		j--
	}
	return i-j == 1 || abbrevs[strings.ToLower(string(rs[j:i]))] // single letters are initials: "S. K."
}

// oneLine shortens s to its first sentence and at most max runes.
func oneLine(s string, max int) string {
	rs := []rune(spaceBeforePunctRe.ReplaceAllString(strings.Join(strings.Fields(s), " "), "$1"))
	for i := 40; i < len(rs)-1 && i < max; i++ { // keep at least a phrase before cutting
		r := rs[i]
		if (r == '.' || r == '।' || r == '?' || r == '!') && rs[i+1] == ' ' && !(r == '.' && abbrevBefore(rs, i)) {
			rs = rs[:i+1]
			break
		}
	}
	if len(rs) > max {
		cut := max
		for cut > max/2 && rs[cut] != ' ' {
			cut--
		}
		rs = append(rs[:cut:cut], '…')
	}
	return string(rs)
}

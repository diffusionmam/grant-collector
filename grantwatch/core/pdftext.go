package core

import (
	"bytes"
	"compress/zlib"
	"io"
	"math"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf16"
)

// A small, dependency-free PDF text reader. It recovers just enough text from
// a document's first pages to quote an order's "Subject:" line; it is not a
// general PDF library. It understands objects and object streams, Flate
// compression, ToUnicode maps and the common single-byte encodings. Scanned
// documents contain images rather than text, so for them, as for encrypted or
// malformed files, it returns nothing.

// pdfMaxStream caps the decoded size of any one stream, so a hostile file
// cannot exhaust memory.
const pdfMaxStream = 8 << 20

type (
	pdfName   string
	pdfRef    int
	pdfDict   map[string]any
	pdfStream struct {
		dict pdfDict
		raw  []byte // still encoded
	}
)

// pdfObj is one indirect object as found in the file, parsed lazily.
type pdfObj struct {
	body   []byte // the object's value; for a stream, its dictionary
	stream []byte // raw stream data, or nil if the object is not a stream
}

type pdfDoc struct {
	objs      map[int]pdfObj
	order     []int // object numbers in file order
	cache     map[int]any
	fontCache map[int]*pdfFont
}

type pdfPage struct {
	dict, res pdfDict
}

// pdfLines returns the text of a PDF's first pages, one entry per line.
func pdfLines(data []byte, maxPages int) (lines []string) {
	defer func() {
		if recover() != nil { // malformed input must never take down a run
			lines = nil
		}
	}()
	if bytes.Contains(data, []byte("/Encrypt")) {
		return nil
	}
	d := parsePDF(data)
	for _, p := range d.pages(maxPages) {
		lines = append(lines, contentLines(d.contents(p.dict), d.fonts(p.res))...)
	}
	return lines
}

var (
	pdfObjRe    = regexp.MustCompile(`(\d+)\s+\d+\s+obj\b`)
	pdfStreamRe = regexp.MustCompile(`stream(?:\r\n|\n|\r)`)
)

// parsePDF indexes every object in the file, including those packed inside
// object streams. It scans for objects directly instead of trusting the
// cross-reference table, which damaged government PDFs often get wrong.
func parsePDF(data []byte) *pdfDoc {
	d := &pdfDoc{objs: map[int]pdfObj{}, cache: map[int]any{}, fontCache: map[int]*pdfFont{}}
	end := 0
	for _, m := range pdfObjRe.FindAllSubmatchIndex(data, -1) {
		if m[0] < end {
			continue // inside the previous object, e.g. in its stream data
		}
		num, err := strconv.Atoi(string(data[m[2]:m[3]]))
		if err != nil {
			continue
		}
		rest := data[m[1]:]
		eo := bytes.Index(rest, []byte("endobj"))
		if eo < 0 {
			break
		}
		obj := pdfObj{body: rest[:eo]}
		objEnd := m[1] + eo + len("endobj")
		if s := pdfStreamRe.FindIndex(rest[:eo]); s != nil && bytes.Contains(rest[:s[0]], []byte("<<")) {
			obj.body = rest[:s[0]]
			raw := rest[s[1]:]
			if n := directLength(obj.body); n >= 0 && n <= len(raw) &&
				bytes.HasPrefix(bytes.TrimLeft(raw[n:], "\r\n\t "), []byte("endstream")) {
				raw = raw[:n]
			} else if es := bytes.Index(raw, []byte("endstream")); es >= 0 {
				raw = bytes.TrimRight(raw[:es], "\r\n")
			} else {
				continue
			}
			obj.stream = raw
			after := m[1] + s[1] + len(raw)
			if eo2 := bytes.Index(data[after:], []byte("endobj")); eo2 >= 0 {
				objEnd = after + eo2 + len("endobj")
			} else {
				objEnd = len(data)
			}
		}
		d.objs[num] = obj
		d.order = append(d.order, num)
		end = objEnd
	}
	d.expandObjectStreams()
	return d
}

// directLength returns a stream dictionary's /Length when it is a plain number.
func directLength(dict []byte) int {
	l := &pdfLexer{b: dict}
	if d, ok := l.value(l.next()).(pdfDict); ok {
		if n, ok := d["Length"].(float64); ok && n >= 0 {
			return int(n)
		}
	}
	return -1
}

// expandObjectStreams adds the objects packed inside /Type /ObjStm streams,
// where modern PDF writers (Word among them) keep font dictionaries.
func (d *pdfDoc) expandObjectStreams() {
	for _, num := range append([]int(nil), d.order...) {
		st, ok := d.object(num).(pdfStream)
		if !ok || st.dict["Type"] != pdfName("ObjStm") {
			continue
		}
		data := d.decodeStream(st)
		n, _ := st.dict["N"].(float64)
		first, _ := st.dict["First"].(float64)
		if data == nil || first < 0 || int(first) > len(data) || n <= 0 || n > 100000 {
			continue
		}
		type entry struct{ num, off int }
		var entries []entry
		l := &pdfLexer{b: data[:int(first)]}
		for i := 0; i < int(n); i++ {
			a, b := l.next(), l.next()
			if a.kind != 'n' || b.kind != 'n' {
				break
			}
			entries = append(entries, entry{int(a.num), int(b.num)})
		}
		for i, e := range entries {
			start, stop := int(first)+e.off, len(data)
			if i+1 < len(entries) {
				stop = int(first) + entries[i+1].off
			}
			if start < 0 || start > stop || stop > len(data) {
				continue
			}
			if _, exists := d.objs[e.num]; !exists {
				d.objs[e.num] = pdfObj{body: data[start:stop]}
				d.order = append(d.order, e.num)
			}
		}
	}
}

// object returns the parsed value of object n: a pdfDict, pdfStream, array,
// number, string, name, or nil.
func (d *pdfDoc) object(n int) any {
	if v, ok := d.cache[n]; ok {
		return v
	}
	o, ok := d.objs[n]
	if !ok {
		return nil
	}
	d.cache[n] = nil // guards against an object that refers to itself
	l := &pdfLexer{b: o.body}
	v := l.value(l.next())
	if o.stream != nil {
		dict, _ := v.(pdfDict)
		v = pdfStream{dict: dict, raw: o.stream}
	}
	d.cache[n] = v
	return v
}

// resolve follows references until it reaches a direct value.
func (d *pdfDoc) resolve(v any) any {
	for i := 0; i < 8; i++ {
		r, ok := v.(pdfRef)
		if !ok {
			return v
		}
		v = d.object(int(r))
	}
	return nil
}

// decodeStream returns a stream's decoded bytes, or nil for encodings that
// never carry text (images) or that this reader does not handle.
func (d *pdfDoc) decodeStream(s pdfStream) []byte {
	var filters []pdfName
	switch f := d.resolve(s.dict["Filter"]).(type) {
	case pdfName:
		filters = []pdfName{f}
	case []any:
		for _, x := range f {
			if n, ok := d.resolve(x).(pdfName); ok {
				filters = append(filters, n)
			}
		}
	}
	data := s.raw
	for _, f := range filters {
		if f != "FlateDecode" && f != "Fl" {
			return nil
		}
		zr, err := zlib.NewReader(bytes.NewReader(data))
		if err != nil {
			return nil
		}
		// Keep whatever decodes, even from a truncated stream.
		data, _ = io.ReadAll(io.LimitReader(zr, pdfMaxStream))
	}
	return data
}

// pages returns up to max pages in reading order, with inherited resources.
func (d *pdfDoc) pages(max int) []pdfPage {
	var root pdfDict
	for _, n := range d.order {
		if dict, ok := d.object(n).(pdfDict); ok && dict["Type"] == pdfName("Catalog") {
			root = dict // the last catalog wins, as in an incrementally updated file
		}
	}
	var out []pdfPage
	visited := map[pdfRef]bool{}
	var walk func(v any, res pdfDict, depth int)
	walk = func(v any, res pdfDict, depth int) {
		if len(out) >= max || depth > 32 {
			return
		}
		if r, ok := v.(pdfRef); ok {
			if visited[r] {
				return
			}
			visited[r] = true
		}
		node, ok := d.resolve(v).(pdfDict)
		if !ok {
			return
		}
		if r, ok := d.resolve(node["Resources"]).(pdfDict); ok {
			res = r
		}
		if kids, ok := d.resolve(node["Kids"]).([]any); ok {
			for _, k := range kids {
				walk(k, res, depth+1)
			}
			return
		}
		if node["Type"] == pdfName("Page") || node["Contents"] != nil {
			out = append(out, pdfPage{dict: node, res: res})
		}
	}
	if root != nil {
		walk(root["Pages"], nil, 0)
	}
	if len(out) == 0 { // no usable page tree: take page objects in file order
		for _, n := range d.order {
			if dict, ok := d.object(n).(pdfDict); ok && dict["Type"] == pdfName("Page") {
				res, _ := d.resolve(dict["Resources"]).(pdfDict)
				out = append(out, pdfPage{dict: dict, res: res})
				if len(out) >= max {
					break
				}
			}
		}
	}
	return out
}

// contents returns a page's decoded content stream(s), concatenated.
func (d *pdfDoc) contents(page pdfDict) []byte {
	var parts []any
	switch c := d.resolve(page["Contents"]).(type) {
	case pdfStream:
		parts = []any{c}
	case []any:
		parts = c
	}
	var buf bytes.Buffer
	for _, p := range parts {
		if s, ok := d.resolve(p).(pdfStream); ok {
			buf.Write(d.decodeStream(s))
			buf.WriteByte('\n')
		}
		if buf.Len() > pdfMaxStream {
			break
		}
	}
	return buf.Bytes()
}

// ---------------------------------------------------------------- fonts

// pdfFont turns the character codes in a content stream back into text.
type pdfFont struct {
	toUni   map[uint32]string // from the font's ToUnicode map, if it has one
	codeLen int               // bytes per character code
	cid     bool              // composite font: without a ToUnicode map its codes are glyph numbers
}

func (d *pdfDoc) fonts(res pdfDict) map[string]*pdfFont {
	out := map[string]*pdfFont{}
	fd, _ := d.resolve(res["Font"]).(pdfDict)
	for name, v := range fd {
		r, isRef := v.(pdfRef)
		if f, ok := d.fontCache[int(r)]; isRef && ok {
			out[name] = f
			continue
		}
		f := d.font(v)
		if isRef {
			d.fontCache[int(r)] = f
		}
		out[name] = f
	}
	return out
}

func (d *pdfDoc) font(v any) *pdfFont {
	f := &pdfFont{codeLen: 1}
	fd, ok := d.resolve(v).(pdfDict)
	if !ok {
		return f
	}
	if fd["Subtype"] == pdfName("Type0") {
		f.codeLen, f.cid = 2, true
	}
	if s, ok := d.resolve(fd["ToUnicode"]).(pdfStream); ok {
		if m, n := parseToUnicode(d.decodeStream(s)); len(m) > 0 {
			f.toUni = m
			if n > 0 && n <= 4 {
				f.codeLen = n
			}
		}
	}
	return f
}

func (f *pdfFont) decode(b []byte) string {
	var sb strings.Builder
	n := f.codeLen
	for i := 0; i+n <= len(b); i += n {
		var code uint32
		for k := 0; k < n; k++ {
			code = code<<8 | uint32(b[i+k])
		}
		if s, ok := f.toUni[code]; ok {
			sb.WriteString(s)
		} else if !f.cid {
			sb.WriteRune(winAnsi(b[i]))
		}
	}
	return sb.String()
}

// parseToUnicode reads a ToUnicode CMap and returns the code-to-text map and
// the number of bytes per code.
func parseToUnicode(data []byte) (map[uint32]string, int) {
	m := map[uint32]string{}
	codeLen := 0
	mode := ""
	var buf [][]byte
	l := &pdfLexer{b: data}
	for len(m) < 70000 {
		t := l.next()
		if t.kind == 0 {
			break
		}
		switch t.kind {
		case 'k':
			switch t.text {
			case "begincodespacerange", "beginbfchar", "beginbfrange":
				mode, buf = t.text, buf[:0]
			case "endcodespacerange", "endbfchar", "endbfrange":
				mode = ""
			}
		case 's':
			if mode == "" {
				continue
			}
			buf = append(buf, t.str)
			switch {
			case mode == "begincodespacerange" && len(buf) == 2:
				codeLen = max(codeLen, len(buf[0]))
				buf = buf[:0]
			case mode == "beginbfchar" && len(buf) == 2:
				m[codeOf(buf[0])] = utf16BE(buf[1])
				if codeLen == 0 { // no codespacerange: the source codes show the width
					codeLen = len(buf[0])
				}
				buf = buf[:0]
			case mode == "beginbfrange" && len(buf) == 3:
				lo, hi, dst := codeOf(buf[0]), codeOf(buf[1]), buf[2]
				for c := lo; c <= hi && c-lo < 65536 && len(dst) >= 2; c++ {
					m[c] = utf16BE(addToLast(dst, c-lo))
				}
				if codeLen == 0 {
					codeLen = len(buf[0])
				}
				buf = buf[:0]
			}
		case '[':
			arr, _ := l.value(t).([]any)
			if mode == "beginbfrange" && len(buf) == 2 {
				lo := codeOf(buf[0])
				for i, e := range arr {
					if s, ok := e.([]byte); ok {
						m[lo+uint32(i)] = utf16BE(s)
					}
				}
				if codeLen == 0 {
					codeLen = len(buf[0])
				}
				buf = buf[:0]
			}
		}
	}
	return m, codeLen
}

func codeOf(b []byte) uint32 {
	var c uint32
	for _, x := range b {
		c = c<<8 | uint32(x)
	}
	return c
}

// addToLast adds k to the final UTF-16 code unit of b, as a bfrange requires.
func addToLast(b []byte, k uint32) []byte {
	out := append([]byte(nil), b...)
	n := len(out)
	v := (uint32(out[n-2])<<8 | uint32(out[n-1])) + k
	out[n-2], out[n-1] = byte(v>>8), byte(v)
	return out
}

func utf16BE(b []byte) string {
	if len(b) == 1 {
		return string(rune(b[0]))
	}
	u := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		u = append(u, uint16(b[i])<<8|uint16(b[i+1]))
	}
	return string(utf16.Decode(u))
}

// cp1252 holds the Windows-1252 characters for bytes 0x80-0x9F. The rest of
// WinAnsiEncoding matches Latin-1, which is close enough for English text in
// fonts without a ToUnicode map.
var cp1252 = [32]rune{
	'€', ' ', '‚', 'ƒ', '„', '…', '†', '‡', 'ˆ', '‰', 'Š', '‹', 'Œ', ' ', 'Ž', ' ',
	' ', '‘', '’', '“', '”', '•', '–', '—', '˜', '™', 'š', '›', 'œ', ' ', 'ž', 'Ÿ',
}

func winAnsi(c byte) rune {
	switch {
	case c < 0x20:
		return ' '
	case c >= 0x80 && c <= 0x9F:
		return cp1252[c-0x80]
	}
	return rune(c)
}

// ---------------------------------------------------------------- content streams

// contentLines runs a page's content stream and collects the text it draws,
// starting a new line wherever the text moves to a new baseline.
func contentLines(content []byte, fonts map[string]*pdfFont) []string {
	var (
		lines   []string
		cur     strings.Builder
		font    *pdfFont
		size    = 1.0 // font size from Tf, in text space units
		scale   = 1.0 // vertical scale of the text matrix
		lead    float64
		lineY   float64 // baseline of the current line
		haveY   bool
		freshBT bool // in a new text object, before any positioning
		ops     []any
	)
	flush := func() {
		if s := strings.Join(strings.Fields(cur.String()), " "); s != "" {
			lines = append(lines, s)
		}
		cur.Reset()
	}
	space := func() {
		if s := cur.String(); s != "" && !strings.HasSuffix(s, " ") {
			cur.WriteByte(' ')
		}
	}
	show := func(v any) {
		b, ok := v.([]byte)
		if !ok {
			return
		}
		if font != nil {
			cur.WriteString(font.decode(b))
			return
		}
		for _, c := range b {
			cur.WriteRune(winAnsi(c))
		}
	}
	// moveTo starts a new line if y is a different baseline, or else
	// separates the words with a space.
	moveTo := func(y float64, gap bool) {
		if haveY && math.Abs(y-lineY) > 0.6*size*scale {
			flush()
		} else if haveY && gap {
			space()
		}
		lineY, haveY, freshBT = y, true, false
	}
	num := func(i int) float64 {
		if i >= 0 && i < len(ops) {
			f, _ := ops[i].(float64)
			return f
		}
		return 0
	}

	l := &pdfLexer{b: content}
	for steps := 0; steps < 3_000_000; steps++ {
		t := l.next()
		if t.kind == 0 {
			break
		}
		if t.kind != 'k' {
			ops = append(ops, l.value(t))
			continue
		}
		n := len(ops)
		switch t.text {
		case "BT":
			freshBT, scale = true, 1
		case "Tf":
			if n >= 2 {
				if name, ok := ops[n-2].(pdfName); ok {
					font = fonts[string(name)]
				}
				if s := num(n - 1); s > 0 {
					size = s
				}
			}
		case "TL":
			lead = num(n - 1)
		case "Tm":
			if n >= 6 {
				if s := math.Abs(num(n - 3)); s > 0 {
					scale = s
				}
				moveTo(num(n-1), true)
			}
		case "Td", "TD":
			if n >= 2 {
				tx, ty := num(n-2), num(n-1)
				if t.text == "TD" {
					lead = -ty
				}
				y := lineY + ty*scale
				if freshBT {
					y = ty // a new text object starts from the page origin
				}
				moveTo(y, freshBT || tx > 0.9*size)
			}
		case "T*":
			flush()
			lineY -= lead * scale
		case "Tj":
			if n >= 1 {
				show(ops[n-1])
			}
		case "'", "\"":
			flush()
			lineY -= lead * scale
			if n >= 1 {
				show(ops[n-1])
			}
		case "TJ":
			if n >= 1 {
				arr, _ := ops[n-1].([]any)
				for _, e := range arr {
					if k, ok := e.(float64); ok {
						if k < -200 { // a gap of a fifth of an em or more is a word break
							space()
						}
					} else {
						show(e)
					}
				}
			}
		case "BI":
			l.skipInlineImage()
		}
		ops = ops[:0]
	}
	flush()
	return lines
}

// ---------------------------------------------------------------- lexer

type pdfLexer struct {
	b []byte
	i int
}

type pdfTok struct {
	kind byte // 0 end, 'n' number, '/' name, 's' string, 'k' keyword, '<' "<<", '>' ">>", '[', ']'
	text string
	str  []byte
	num  float64
}

func pdfSpace(c byte) bool {
	switch c {
	case ' ', '\n', '\r', '\t', '\f', 0:
		return true
	}
	return false
}

func pdfDelim(c byte) bool { return strings.IndexByte("()<>[]{}/%", c) >= 0 }

func (l *pdfLexer) next() pdfTok {
	for l.i < len(l.b) {
		c := l.b[l.i]
		switch {
		case pdfSpace(c):
			l.i++
		case c == '%':
			for l.i < len(l.b) && l.b[l.i] != '\n' && l.b[l.i] != '\r' {
				l.i++
			}
		case c == '<' && l.i+1 < len(l.b) && l.b[l.i+1] == '<':
			l.i += 2
			return pdfTok{kind: '<'}
		case c == '>' && l.i+1 < len(l.b) && l.b[l.i+1] == '>':
			l.i += 2
			return pdfTok{kind: '>'}
		case c == '[' || c == ']':
			l.i++
			return pdfTok{kind: c}
		case c == '(':
			return pdfTok{kind: 's', str: l.literal()}
		case c == '<':
			return pdfTok{kind: 's', str: l.hex()}
		case c == '/':
			l.i++
			return pdfTok{kind: '/', text: l.name()}
		case pdfDelim(c): // stray ')' or '>', or a PostScript brace
			l.i++
		default:
			start := l.i
			for l.i < len(l.b) && !pdfSpace(l.b[l.i]) && !pdfDelim(l.b[l.i]) {
				l.i++
			}
			w := string(l.b[start:l.i])
			if strings.IndexByte("+-.0123456789", w[0]) >= 0 {
				if f, err := strconv.ParseFloat(w, 64); err == nil {
					return pdfTok{kind: 'n', num: f}
				}
			}
			return pdfTok{kind: 'k', text: w}
		}
	}
	return pdfTok{}
}

func (l *pdfLexer) name() string {
	start := l.i
	for l.i < len(l.b) && !pdfSpace(l.b[l.i]) && !pdfDelim(l.b[l.i]) {
		l.i++
	}
	n := l.b[start:l.i]
	if bytes.IndexByte(n, '#') < 0 {
		return string(n)
	}
	var out []byte
	for j := 0; j < len(n); j++ {
		if n[j] == '#' && j+2 < len(n) {
			if v, err := strconv.ParseUint(string(n[j+1:j+3]), 16, 8); err == nil {
				out = append(out, byte(v))
				j += 2
				continue
			}
		}
		out = append(out, n[j])
	}
	return string(out)
}

func (l *pdfLexer) literal() []byte {
	l.i++ // opening (
	var out []byte
	depth := 1
	for l.i < len(l.b) {
		c := l.b[l.i]
		l.i++
		switch c {
		case '(':
			depth++
			out = append(out, c)
		case ')':
			if depth--; depth == 0 {
				return out
			}
			out = append(out, c)
		case '\\':
			if l.i >= len(l.b) {
				return out
			}
			e := l.b[l.i]
			l.i++
			switch e {
			case 'n':
				out = append(out, '\n')
			case 'r':
				out = append(out, '\r')
			case 't':
				out = append(out, '\t')
			case 'b':
				out = append(out, '\b')
			case 'f':
				out = append(out, '\f')
			case '\r': // line continuation
				if l.i < len(l.b) && l.b[l.i] == '\n' {
					l.i++
				}
			case '\n': // line continuation
			default:
				if e >= '0' && e <= '7' {
					v := int(e - '0')
					for k := 0; k < 2 && l.i < len(l.b) && l.b[l.i] >= '0' && l.b[l.i] <= '7'; k++ {
						v = v*8 + int(l.b[l.i]-'0')
						l.i++
					}
					out = append(out, byte(v))
				} else {
					out = append(out, e) // \( \) \\ and unknown escapes
				}
			}
		default:
			out = append(out, c)
		}
	}
	return out
}

func (l *pdfLexer) hex() []byte {
	l.i++ // opening <
	var out []byte
	var hi byte
	half := false
	for l.i < len(l.b) {
		c := l.b[l.i]
		l.i++
		if c == '>' {
			break
		}
		v, ok := hexVal(c)
		if !ok {
			continue
		}
		if half {
			out = append(out, hi<<4|v)
		} else {
			hi = v
		}
		half = !half
	}
	if half {
		out = append(out, hi<<4)
	}
	return out
}

func hexVal(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

// value parses one PDF value that begins with token t.
func (l *pdfLexer) value(t pdfTok) any {
	switch t.kind {
	case '<':
		d := pdfDict{}
		for {
			k := l.next()
			if k.kind == '>' || k.kind == 0 {
				return d
			}
			if k.kind == '/' {
				d[k.text] = l.value(l.next())
			}
		}
	case '[':
		var a []any
		for {
			e := l.next()
			if e.kind == ']' || e.kind == 0 {
				return a
			}
			a = append(a, l.value(e))
		}
	case '/':
		return pdfName(t.text)
	case 's':
		return t.str
	case 'n':
		save := l.i // "12 0 R" is a reference to object 12
		if g := l.next(); g.kind == 'n' {
			if r := l.next(); r.kind == 'k' && r.text == "R" {
				return pdfRef(int(t.num))
			}
		}
		l.i = save
		return t.num
	case 'k':
		switch t.text {
		case "true":
			return true
		case "false":
			return false
		}
	}
	return nil
}

var inlineImageEnd = regexp.MustCompile(`[\x00\t\n\f\r ]EI(?:[\x00\t\n\f\r ]|$)`)

// skipInlineImage jumps over the binary data of an inline image (BI ... ID data EI).
func (l *pdfLexer) skipInlineImage() {
	id := bytes.Index(l.b[l.i:], []byte("ID"))
	if id < 0 {
		l.i = len(l.b)
		return
	}
	start := l.i + id + 2
	if loc := inlineImageEnd.FindIndex(l.b[start:]); loc != nil {
		l.i = start + loc[1]
	} else {
		l.i = len(l.b)
	}
}

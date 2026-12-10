// Package rules は「決まり」と「ワクチン」を扱う。
//
//   - 決まり（設定ファイルの rules:）：利用者が足す。URL・ヘッダー・IP などのパターンに当たったら
//     通す（allow）／止める（block）／見るだけ（observe）／点数を足す（score）。上から順に見て、
//     allow か block に当たったらそこで決まる。
//   - ワクチン：脆弱性 1 件ごとの防御。手口が決まっているので、当たったら止める。
//     組み込みのもの（vaccines/*.yaml）に加え、vaccine_dir に YAML を置けば再起動で追加できる。
package rules

import (
	"bytes"
	"embed"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mamori/internal/pathnorm"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync/atomic"

	"gopkg.in/yaml.v3"
)

type Action string

const (
	Allow   Action = "allow"
	Block   Action = "block"
	Observe Action = "observe"
	Score   Action = "score"
	Off     Action = "off"
	// Challenge は確認画面を出す（通行証を持っていれば通す）
	Challenge Action = "challenge"
)

func (a Action) valid() bool {
	return a == Allow || a == Block || a == Observe || a == Score || a == Off || a == Challenge
}

// Cond は当たる条件。書いた項目はすべて満たす必要がある（AND）。
type Cond struct {
	Hosts             []string          `yaml:"hosts,omitempty"`
	Methods           []string          `yaml:"methods,omitempty"`
	Path              string            `yaml:"path,omitempty"`        // 完全一致
	PathPrefix        string            `yaml:"path_prefix,omitempty"` // 前方一致（/ の区切りで）
	PathRegex         string            `yaml:"path_regex,omitempty"`  // デコード後のパス
	RawRegex          string            `yaml:"raw_regex,omitempty"`   // 届いたままの URI（パス＋クエリ）
	QueryRegex        string            `yaml:"query_regex,omitempty"` // デコード後のクエリ
	UARegex           string            `yaml:"ua_regex,omitempty"`
	Headers           map[string]string `yaml:"headers,omitempty"` // 名前 → 正規表現（"" は「ある」だけ）
	AnyHeaderRegex    string            `yaml:"any_header_regex,omitempty"`
	ContentType       string            `yaml:"content_type,omitempty"`         // 前方一致
	BodyRegex         string            `yaml:"body_regex,omitempty"`           // 本文の先頭（body_scan_kb まで）
	Chunked           bool              `yaml:"chunked,omitempty"`              // Content-Length が無く、chunked で送られてきた
	ContentLengthOver int64             `yaml:"content_length_over,omitempty"`  // 本文がこのバイト数を超える（長さ不明も含む）
	MultipartParts    int               `yaml:"multipart_parts_over,omitempty"` // マルチパートの部品がこの数を超える（本文の先頭で数える）
	CIDRs             []string          `yaml:"cidrs,omitempty"`
	NotCIDRs          []string          `yaml:"not_cidrs,omitempty"`

	c *compiled
}

type compiled struct {
	path, raw, query, ua, anyHdr, body *regexp.Regexp
	hdr                                map[string]*regexp.Regexp
	cidrs, notCidrs                    []*net.IPNet
}

func (c *Cond) empty() bool {
	return len(c.Hosts) == 0 && len(c.Methods) == 0 && c.Path == "" && c.PathPrefix == "" && c.PathRegex == "" &&
		c.RawRegex == "" && c.QueryRegex == "" && c.UARegex == "" && len(c.Headers) == 0 && c.AnyHeaderRegex == "" &&
		c.ContentType == "" && c.BodyRegex == "" && len(c.CIDRs) == 0 && len(c.NotCIDRs) == 0 &&
		!c.Chunked && c.MultipartParts == 0 && c.ContentLengthOver == 0
}

func (c *Cond) compile() error {
	cc := &compiled{hdr: map[string]*regexp.Regexp{}}
	var err error
	re := func(s string) *regexp.Regexp {
		if s == "" || err != nil {
			return nil
		}
		var r *regexp.Regexp
		r, err = regexp.Compile(s)
		if err != nil {
			err = fmt.Errorf("正規表現 %q: %w", s, err)
		}
		return r
	}
	cc.path, cc.raw, cc.query = re(c.PathRegex), re(c.RawRegex), re(c.QueryRegex)
	cc.ua, cc.anyHdr, cc.body = re(c.UARegex), re(c.AnyHeaderRegex), re(c.BodyRegex)
	for k, v := range c.Headers {
		cc.hdr[http.CanonicalHeaderKey(k)] = re(v)
	}
	if err != nil {
		return err
	}
	for _, list := range []struct {
		src []string
		dst *[]*net.IPNet
	}{{c.CIDRs, &cc.cidrs}, {c.NotCIDRs, &cc.notCidrs}} {
		for _, s := range list.src {
			if !strings.Contains(s, "/") {
				if strings.Contains(s, ":") {
					s += "/128"
				} else {
					s += "/32"
				}
			}
			_, n, e := net.ParseCIDR(s)
			if e != nil {
				return fmt.Errorf("IP の範囲 %q が正しくありません", s)
			}
			*list.dst = append(*list.dst, n)
		}
	}
	for i, m := range c.Methods {
		c.Methods[i] = strings.ToUpper(m)
	}
	for i, h := range c.Hosts {
		c.Hosts[i] = strings.ToLower(h)
	}
	c.c = cc
	return nil
}

// Req は照合に使うリクエストの情報。
type Req struct {
	R    *http.Request
	IP   net.IP
	Host string // 小文字・ポートなし
	Body []byte // 先頭だけ（読まなかったときは nil）

	clean string // 形をそろえたパス（最初に使うときに作る）
	// cleanOnly は「通す」決まりを照合している間だけ true：path_regex を、そろえた形だけで比べる
	// （/static/../admin/ のような書き方で、通す決まりに当たらないように）
	cleanOnly bool
}

// cleanPath は判定用に形をそろえたパス（// ・/./・/../・;〜 を解いたもの）。
func (q *Req) cleanPath() string {
	if q.clean == "" {
		q.clean = pathnorm.Clean(q.R.URL.Path)
	}
	return q.clean
}

func inNets(ip net.IP, nets []*net.IPNet) bool {
	for _, n := range nets {
		if ip != nil && n.Contains(ip) {
			return true
		}
	}
	return false
}

// matchBody は本文をそのまま照合し、URL エンコードのフォームなら戻したものでも照合する
// （%5F%5Fproto%5F%5F のように書いて逃げるのを防ぐ）。
func matchBody(re *regexp.Regexp, r *http.Request, body []byte) bool {
	if re.Match(body) {
		return true
	}
	if !strings.Contains(strings.ToLower(r.Header.Get("Content-Type")), "x-www-form-urlencoded") && !bytes.Contains(body, []byte("%")) {
		return false
	}
	if d, err := url.QueryUnescape(string(body)); err == nil {
		return re.MatchString(d)
	}
	if d, err := url.PathUnescape(string(body)); err == nil {
		return re.MatchString(d)
	}
	return false
}

// multipartParts は本文（の先頭）にあるマルチパートの部品の数を数える。
func multipartParts(r *http.Request, body []byte) int {
	if body == nil {
		return 0
	}
	_, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || params["boundary"] == "" {
		return 0
	}
	return bytes.Count(body, []byte("--"+params["boundary"])) - 1
}

// hasPathPrefix はパスの区切りで前方一致を見る。/admin は /admin と /admin/... に当たり、/admins には当たらない。
// 区切りを気にしないときは、末尾を / にするか path_regex を使う。
func hasPathPrefix(p, prefix string) bool {
	if strings.HasSuffix(prefix, "/") {
		return strings.HasPrefix(p, prefix)
	}
	return p == prefix || strings.HasPrefix(p, prefix+"/")
}

func (c *Cond) match(q *Req) bool {
	if c.c == nil || c.empty() {
		return false
	}
	r := q.R
	cc := c.c
	if len(c.Hosts) > 0 && !slices.Contains(c.Hosts, q.Host) {
		return false
	}
	if len(c.Methods) > 0 && !slices.Contains(c.Methods, r.Method) {
		return false
	}
	// path・path_prefix は形をそろえたパスで比べる（//admin/ や /static/../admin/ で外れない・当たらないように）。
	// path_regex は攻撃の書き方を見つけるのに使うので、届いたままの形でも比べる。
	p := q.cleanPath()
	if c.Path != "" && p != c.Path {
		return false
	}
	if c.PathPrefix != "" && !hasPathPrefix(p, c.PathPrefix) {
		return false
	}
	if cc.path != nil && !cc.path.MatchString(p) && (q.cleanOnly || !cc.path.MatchString(r.URL.Path)) {
		return false
	}
	if cc.raw != nil && !cc.raw.MatchString(r.RequestURI) {
		return false
	}
	if cc.query != nil {
		qs, err := url.QueryUnescape(r.URL.RawQuery)
		if err != nil {
			qs = r.URL.RawQuery
		}
		if !cc.query.MatchString(qs) {
			return false
		}
	}
	if cc.ua != nil && !cc.ua.MatchString(r.UserAgent()) {
		return false
	}
	for k, re := range cc.hdr {
		vals, ok := r.Header[k]
		if !ok {
			return false
		}
		if re != nil && !slices.ContainsFunc(vals, re.MatchString) {
			return false
		}
	}
	if cc.anyHdr != nil {
		hit := false
		for _, vals := range r.Header {
			if slices.ContainsFunc(vals, cc.anyHdr.MatchString) {
				hit = true
				break
			}
		}
		if !hit {
			return false
		}
	}
	if c.ContentType != "" && !strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), strings.ToLower(c.ContentType)) {
		return false
	}
	if cc.body != nil && (q.Body == nil || !matchBody(cc.body, r, q.Body)) {
		return false
	}
	if c.ContentLengthOver > 0 && r.ContentLength >= 0 && r.ContentLength <= c.ContentLengthOver {
		return false
	}
	if c.Chunked && !slices.Contains(r.TransferEncoding, "chunked") {
		return false
	}
	if c.MultipartParts > 0 && multipartParts(r, q.Body) <= c.MultipartParts {
		return false
	}
	if len(cc.cidrs) > 0 && !inNets(q.IP, cc.cidrs) {
		return false
	}
	if len(cc.notCidrs) > 0 && inNets(q.IP, cc.notCidrs) {
		return false
	}
	return true
}

// Rule は決まり 1 つ、またはワクチン 1 本。
type Rule struct {
	ID        string   `yaml:"id"`
	Layer     string   `yaml:"layer,omitempty"` // packet は通信の層のワクチン（netvac が扱う）
	Name      string   `yaml:"name"`
	CVE       []string `yaml:"cve,omitempty"`
	Published string   `yaml:"published,omitempty"` // 脆弱性が公表された日
	Reference string   `yaml:"reference,omitempty"`
	Note      string   `yaml:"note,omitempty"` // 注意（誤検知になりうる場面など）
	Action    Action   `yaml:"action"`
	Score     int      `yaml:"score,omitempty"`
	Cond      `yaml:",inline"`
	Any       []Cond `yaml:"any,omitempty"` // どれか 1 つに当たればよい（OR）

	vaccine bool
	hits    atomic.Int64
	cur     atomic.Value // 今の効き方（管理画面から変えられる）。Action は設定ファイルの値
}

func (r *Rule) act() Action {
	if a, ok := r.cur.Load().(Action); ok {
		return a
	}
	return r.Action
}

func (r *Rule) prepare() error {
	if r.Action == "" {
		r.Action = Block
	}
	if !r.Action.valid() {
		return fmt.Errorf("%s: action %q は allow / block / challenge / observe / score / off のどれかです", r.label(), r.Action)
	}
	if r.Action == Score && r.Score == 0 {
		return fmt.Errorf("%s: action: score には score: の点数が必要です", r.label())
	}
	if r.Cond.empty() && len(r.Any) == 0 {
		return fmt.Errorf("%s: 条件が 1 つもありません", r.label())
	}
	r.cur.Store(r.Action)
	if err := r.Cond.compile(); err != nil {
		return fmt.Errorf("%s: %w", r.label(), err)
	}
	for i := range r.Any {
		if r.Any[i].empty() {
			return fmt.Errorf("%s: any の %d 番目に条件がありません", r.label(), i+1)
		}
		if err := r.Any[i].compile(); err != nil {
			return fmt.Errorf("%s: %w", r.label(), err)
		}
	}
	return nil
}

func (r *Rule) label() string {
	if r.ID != "" {
		return r.ID
	}
	return r.Name
}

func (r *Rule) needsBody() bool {
	if r.BodyRegex != "" || r.MultipartParts > 0 {
		return true
	}
	return slices.ContainsFunc(r.Any, func(c Cond) bool { return c.BodyRegex != "" || c.MultipartParts > 0 })
}

func (r *Rule) match(q *Req) bool {
	q.cleanOnly = r.act() == Allow
	defer func() { q.cleanOnly = false }()
	if r.Cond.match(q) {
		return true
	}
	for i := range r.Any {
		if r.Any[i].match(q) {
			return true
		}
	}
	return false
}

// Hit は当たった決まり・ワクチン。
type Hit struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Action  Action `json:"action"`
	Score   int    `json:"score"`
	Vaccine bool   `json:"vaccine"`
}

// SignalName はログ・点数の理由に使う名前。
func (h Hit) SignalName() string {
	if h.Vaccine {
		return "vaccine:" + h.ID
	}
	return "rule:" + h.ID
}

type Result struct {
	Allow     bool
	Block     bool
	Challenge bool // 確認画面を出す（通行証が無ければ）
	Hits      []Hit
}

// Set は読み込んだ決まりとワクチンのすべて。
type Set struct {
	user     []*Rule
	vaccines []*Rule
	needBody bool
}

//go:embed vaccines/*.yaml
var builtin embed.FS

// parseVaccines は YAML（1 本、または「---」区切りで複数本）を読む。
func parseVaccines(b []byte, src string) ([]*Rule, error) {
	dec := yaml.NewDecoder(strings.NewReader(string(b)))
	var out []*Rule
	for {
		r := &Rule{}
		err := dec.Decode(r)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return out, nil
			}
			return nil, fmt.Errorf("%s: %w", src, err)
		}
		if r.Layer == "packet" {
			continue
		}
		if r.ID == "" {
			return nil, fmt.Errorf("%s: ワクチンには id が必要です", src)
		}
		r.vaccine = true
		out = append(out, r)
	}
}

// New は決まりとワクチンを読み、設定で効き方を変える。
//   - user: 設定ファイルの rules:
//   - overrides: 設定ファイルの vaccines:（ワクチンの id → block / observe / off）
//   - dir: 追加のワクチンを置くフォルダ（無ければ組み込みだけ）
func New(user []*Rule, overrides map[string]string, dir string) (*Set, error) {
	s := &Set{}
	for i, r := range user {
		if r.ID == "" {
			r.ID = fmt.Sprintf("rule%d", i+1)
		}
		if err := r.prepare(); err != nil {
			return nil, fmt.Errorf("rules: %w", err)
		}
		s.user = append(s.user, r)
	}

	byID := map[string]*Rule{}
	add := func(rs []*Rule) {
		for _, r := range rs {
			byID[r.ID] = r // 同じ id は後から読んだもの（vaccine_dir）が勝つ
		}
	}
	files, _ := fs.Glob(builtin, "vaccines/*.yaml")
	for _, f := range files {
		b, _ := builtin.ReadFile(f)
		rs, err := parseVaccines(b, f)
		if err != nil {
			return nil, err
		}
		add(rs)
	}
	if dir != "" {
		ents, err := filepath.Glob(filepath.Join(dir, "*.yaml"))
		if err != nil {
			return nil, err
		}
		for _, f := range ents {
			b, err := os.ReadFile(f)
			if err != nil {
				return nil, err
			}
			rs, err := parseVaccines(b, f)
			if err != nil {
				return nil, err
			}
			add(rs)
		}
	}
	for id, a := range overrides {
		r, ok := byID[id]
		if !ok {
			return nil, fmt.Errorf("vaccines: %q というワクチンはありません（mamori -vaccines で一覧）", id)
		}
		act := Action(a)
		if act != Block && act != Observe && act != Off {
			return nil, fmt.Errorf("vaccines: %s の効き方は block / observe / off のどれかです", id)
		}
		r.Action = act
	}
	for _, r := range byID {
		if err := r.prepare(); err != nil {
			return nil, fmt.Errorf("ワクチン %w", err)
		}
		s.vaccines = append(s.vaccines, r)
	}
	sort.Slice(s.vaccines, func(i, j int) bool {
		a, b := s.vaccines[i], s.vaccines[j]
		return a.Published > b.Published || a.Published == b.Published && a.ID < b.ID
	})
	for _, r := range append(slices.Clone(s.user), s.vaccines...) {
		if r.needsBody() { // 管理画面で入れ直すこともあるので、切ってあっても本文は読む
			s.needBody = true
		}
	}
	return s, nil
}

// NeedsBody は本文の先頭を読む必要があるか。
func (s *Set) NeedsBody(r *http.Request) bool {
	if !s.needBody || r.Body == nil || r.Body == http.NoBody || r.ContentLength == 0 {
		return false
	}
	return r.Method == "POST" || r.Method == "PUT" || r.Method == "PATCH"
}

func hitOf(r *Rule, a Action) Hit {
	sc := r.Score
	if a == Block && sc == 0 {
		sc = 20
	}
	if a == Observe || a == Challenge {
		sc = 0
	}
	return Hit{ID: r.ID, Name: r.Name, Action: a, Score: sc, Vaccine: r.vaccine}
}

// Check は決まり→ワクチンの順に照合する。
func (s *Set) Check(q *Req) Result {
	var res Result
	for _, r := range s.user {
		if r.act() == Off || !r.match(q) {
			continue
		}
		r.hits.Add(1)
		h := hitOf(r, r.act())
		res.Hits = append(res.Hits, h)
		switch r.act() {
		case Allow:
			res.Allow = true
			return res
		case Block:
			res.Block = true
			return res
		case Challenge:
			res.Challenge = true
			return res
		}
	}
	for _, r := range s.vaccines {
		if r.act() == Off || !r.match(q) {
			continue
		}
		r.hits.Add(1)
		res.Hits = append(res.Hits, hitOf(r, r.act()))
		if r.act() == Block {
			res.Block = true
			return res
		}
	}
	return res
}

// Info は管理画面・一覧用。
type Info struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	CVE       []string `json:"cve,omitempty"`
	Published string   `json:"published,omitempty"`
	Reference string   `json:"reference,omitempty"`
	Note      string   `json:"note,omitempty"`
	Action    Action   `json:"action"`     // 今の効き方
	Config    Action   `json:"configured"` // 設定ファイル（または組み込み）の効き方
	Choices   []Action `json:"choices"`    // 管理画面で選べる効き方
	Hits      int64    `json:"hits"`
}

// choices は管理画面で選べる効き方。ワクチンは止める・見るだけ・切る、
// 決まりは設定ファイルの効き方・見るだけ・切る。
func (r *Rule) choices() []Action {
	if r.vaccine {
		return []Action{Block, Observe, Off}
	}
	out := []Action{r.Action}
	for _, a := range []Action{Observe, Off} {
		if a != r.Action {
			out = append(out, a)
		}
	}
	return out
}

func infos(rs []*Rule) []Info {
	out := make([]Info, 0, len(rs))
	for _, r := range rs {
		out = append(out, Info{r.ID, r.Name, r.CVE, r.Published, r.Reference, r.Note, r.act(), r.Action, r.choices(), r.hits.Load()})
	}
	return out
}

// SetAction は管理画面からワクチン・決まりの効き方を変える。
func (s *Set) SetAction(vaccine bool, id string, a Action) error {
	list := s.user
	if vaccine {
		list = s.vaccines
	}
	for _, r := range list {
		if r.ID != id {
			continue
		}
		if !slices.Contains(r.choices(), a) {
			return fmt.Errorf("%s には %q を選べません", id, a)
		}
		r.cur.Store(a)
		return nil
	}
	return fmt.Errorf("%q が見つかりません", id)
}

// Overrides は設定ファイルと違う効き方になっているものだけを返す（保存用）。
func (s *Set) Overrides(vaccine bool) map[string]Action {
	list := s.user
	if vaccine {
		list = s.vaccines
	}
	m := map[string]Action{}
	for _, r := range list {
		if a := r.act(); a != r.Action {
			m[r.ID] = a
		}
	}
	return m
}

func (s *Set) Vaccines() []Info { return infos(s.vaccines) }
func (s *Set) Rules() []Info    { return infos(s.user) }

// Title は理由の名前（vaccine:xxx / rule:xxx）から表示名を返す。
func (s *Set) Title(signal string) string {
	id, isV := strings.CutPrefix(signal, "vaccine:")
	list := s.vaccines
	if !isV {
		var ok bool
		if id, ok = strings.CutPrefix(signal, "rule:"); !ok {
			return ""
		}
		list = s.user
	}
	for _, r := range list {
		if r.ID == id {
			if isV {
				return "ワクチン：" + r.Name
			}
			return "決まり：" + r.Name
		}
	}
	return ""
}

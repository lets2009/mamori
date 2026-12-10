// Package detect は「人がブラウザで見ているとは思えない」リクエストを点数で見分ける。
//
// 見る観点は 2 つ。
//  1. 見た目（Static）：HTTP としては正しいが、名乗っているブラウザなら必ず付けるはずの
//     ヘッダーが無い、TLS の癖が違う、など。
//  2. 振る舞い（Behavior）：こちらが送った HTML に載っていない URL ばかりに来る、
//     存在しない URL を続けて叩く、人では無理な速さ、など。相手ごとに積み上げる。
package detect

import (
	"context"
	"encoding/json"
	"errors"
	"mamori/internal/pathnorm"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
)

type Options struct {
	BlockScore      int
	BanAfterBlocks  int
	BanDuration     time.Duration
	MinChromeMajor  int
	MinFirefoxMajor int
	VerifyGoodBots  bool
	AllowCIDRs      []*net.IPNet
	Resolver        Resolver
	MaxClients      int
	// ログインの総当たり対策
	LoginPaths       []string
	LoginMaxPer10Min int
	// LoginMaxPer10MinIP は 1 つの IP から（User-Agent を変えても）10 分に送れるログインの数。
	// 0 なら LoginMaxPer10Min の 3 倍（1 つの IP を何人かで使う回線の人を止めないよう、相手ごとより緩い）。
	LoginMaxPer10MinIP int
	LoginSurgePerMin   int
	// Switches は管理画面から入れたり切ったりする守り（nil ならすべて入）
	Switches *Switches
	// LearnPath は覚えた「普通にあるパス」を保存するファイル（空なら保存しない）
	LearnPath string
}

type Decision struct {
	Static      int      `json:"static"`
	Behavior    int      `json:"behavior"`
	Total       int      `json:"total"`
	Signals     []Signal `json:"signals,omitempty"`
	Block       bool     `json:"block"`
	Banned      bool     `json:"banned"`
	NewBan      bool     `json:"new_ban,omitempty"`
	BanScope    string   `json:"ban_scope,omitempty"` // ip（IP ごと）／client（その相手だけ）
	Strong      bool     `json:"strong,omitempty"`    // はっきりした攻撃（ワクチン・探り・攻撃の書き方）を含む＝確認画面では済ませない
	Allowlisted bool     `json:"allowlisted,omitempty"`
	VerifiedBot bool     `json:"verified_bot,omitempty"`
}

type Input struct {
	R    *http.Request
	IP   string
	Host string // 小文字・ポートなし
	TLS  *TLSInfo
	// Secure は HTTPS で来たか（前に nginx がいるときは r.TLS が無いので、こちらで渡す）
	Secure bool
	// Extra は決まり・ワクチンで当たった分（振る舞いの点数として積む）
	Extra []Signal
	// ForceBlock は決まり・ワクチンで「止める」に当たったとき
	ForceBlock bool
	// Verified は確認画面を通った人（通行証あり）。見た目・回遊の点数は数えない（攻撃・ログインは数える）
	Verified bool
}

type Engine struct {
	opt   Options
	store *Store
	known *Known
	bots  *BotVerifier
	now   func() time.Time
	login loginCounter
}

// loginCounter はサイト全体のログイン送信の数（分ごと）。分散した総当たりを見つける。
type loginCounter struct {
	mu        sync.Mutex
	minute    int64
	cur, prev int
}

func (l *loginCounter) add(now time.Time) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	m := now.Unix() / 60
	switch {
	case m == l.minute:
	case m == l.minute+1:
		l.prev, l.cur, l.minute = l.cur, 0, m
	default:
		l.prev, l.cur, l.minute = 0, 0, m
	}
	l.cur++
	return max(l.cur, l.prev)
}

func New(opt Options) *Engine {
	if opt.MaxClients == 0 {
		opt.MaxClients = 200000
	}
	if opt.LoginMaxPer10MinIP == 0 {
		opt.LoginMaxPer10MinIP = opt.LoginMaxPer10Min * 3
	}
	if opt.Switches == nil {
		opt.Switches = NewSwitches()
	}
	return &Engine{opt: opt, store: NewStore(opt.MaxClients), known: NewKnown(),
		bots: NewBotVerifier(opt.Resolver), now: time.Now}
}

// Run は古い状態の掃除と、覚えたことの保存（5 分ごと・止まるとき）を行う。
func (e *Engine) Run(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	n := 0
	for {
		select {
		case <-ctx.Done():
			e.SaveLearned()
			return
		case <-t.C:
			e.store.Sweep(e.now())
			if n++; n%5 == 0 {
				e.SaveLearned()
			}
		}
	}
}

// MarkWordPress は host が WordPress のサイトだと覚える（返した HTML に /wp-content/ などがあった）。
func (e *Engine) MarkWordPress(host string) { e.known.MarkWordPress(host) }

// SaveLearned は覚えた「普通にあるパス」をファイルに書く（別名に書いてから置き換える）。
func (e *Engine) SaveLearned() error {
	if e.opt.LearnPath == "" {
		return nil
	}
	b, err := json.Marshal(e.known.snapshot())
	if err != nil {
		return err
	}
	tmp := e.opt.LearnPath + ".tmp"
	if err := os.WriteFile(tmp, b, 0o640); err != nil {
		return err
	}
	return os.Rename(tmp, e.opt.LearnPath)
}

// LoadLearned は保存した「普通にあるパス」を読む（無ければ何もしない）。
func (e *Engine) LoadLearned() (int, error) {
	if e.opt.LearnPath == "" {
		return 0, nil
	}
	b, err := os.ReadFile(e.opt.LearnPath)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	var f knownFile
	if err := json.Unmarshal(b, &f); err != nil {
		return 0, err
	}
	e.known.restore(f)
	return len(f.Paths), nil
}

func (e *Engine) allowlisted(ip string) bool {
	p := net.ParseIP(ip)
	if p == nil {
		return false
	}
	for _, n := range e.opt.AllowCIDRs {
		if n.Contains(p) {
			return true
		}
	}
	return false
}

// Evaluate はリクエストを転送する前に点数をつける。
// 返した *Client は応答後の Observe に渡す（nil のときは呼ばなくてよい）。
func (e *Engine) Evaluate(in Input) (Decision, *Client) {
	now := e.now()
	r := in.R
	if e.allowlisted(in.IP) {
		return Decision{Allowlisted: true}, nil
	}
	if _, banned := e.store.BannedUntil(in.IP, now); banned {
		return Decision{Banned: true, Block: true, BanScope: "ip", Strong: true}, nil
	}

	uaStr := r.UserAgent()
	c := e.store.Get(in.IP, uaStr, now)
	c.mu.Lock()
	clientBanned := c.bannedUntil.After(now)
	if clientBanned && in.Verified { // 確認画面を通ったら、その相手だけの締め出しは解く
		c.bannedUntil = time.Time{}
		clientBanned = false
	}
	if in.Verified && !c.verified { // 通った時に、それまでの回遊などでたまった点数を消す（人だと分かったので）
		c.verified = true
		c.behavior = 0
		c.blocks = c.blocks[:0]
	}
	c.mu.Unlock()
	if clientBanned {
		return Decision{Banned: true, Block: true, BanScope: "client"}, nil
	}
	// 判定には形をそろえたパスを使う（//wp-login.php や /./admin/ と書いて照合から外れるのを防ぐ）
	path := pathnorm.Clean(r.URL.Path)

	if sfx := ClaimedGoodBot(uaStr); sfx != nil && e.opt.VerifyGoodBots {
		if e.bots.Verify(in.IP, sfx, now) {
			c.mu.Lock()
			c.lastSeen = now
			c.mu.Unlock()
			return Decision{VerifiedBot: true}, c
		}
		d := Decision{Signals: append([]Signal{{"fake_good_bot", 20, Static}}, in.Extra...)}
		return e.finish(c, d, now, 20, sumScore(in.Extra), in.IP, in.ForceBlock, isCrossSite(r)), c
	}

	ua := ParseUA(uaStr)
	sig := staticSignals(r, ua, in.TLS, in.Secure || r.TLS != nil, e.opt.MinChromeMajor, e.opt.MinFirefoxMajor)

	c.mu.Lock()
	sig = append(sig, e.behaviorSignals(c, in, path, now)...)
	c.mu.Unlock()
	sig = e.filterBySwitch(sig)
	if in.Verified || IsSearchCrawler(uaStr) {
		kept := sig[:0]
		for _, x := range sig {
			if strongSignals[x.Name] || signalGroup[x.Name] == "login" {
				kept = append(kept, x)
			}
		}
		sig = kept
	}
	for _, x := range in.Extra {
		x.Kind = Behavior
		sig = append(sig, x)
	}

	var st, bh int
	for _, s := range sig {
		if s.Kind == Static {
			st += s.Score
		} else {
			bh += s.Score
		}
	}
	return e.finish(c, Decision{Signals: sig}, now, st, bh, in.IP, in.ForceBlock, isCrossSite(r)), c
}

// isCrossSite は、ブラウザが「ほかのサイトのページから送らされた」と言っているリクエストか。
// ほかのサイトに <img src="https://守っているサイト/.env"> を置くだけで、見た人のブラウザがその人の IP から
// 取りに来る。これを締め出しに数えると、他人を締め出させることができてしまう。
func isCrossSite(r *http.Request) bool {
	return r.Header.Get("Sec-Fetch-Site") == "cross-site"
}

// isLoginPath はログインの送信先か。末尾の / の有無は区別しない（/login/ と書いて数えられないのを防ぐ）。
func (e *Engine) isLoginPath(path string) bool {
	if slices.Contains(e.opt.LoginPaths, path) {
		return true
	}
	if t := strings.TrimSuffix(path, "/"); t != path && t != "" {
		return slices.Contains(e.opt.LoginPaths, t)
	}
	return slices.Contains(e.opt.LoginPaths, path+"/")
}

// signalGroup は理由がどの守り（Switches）に属するか。
var signalGroup = map[string]string{
	"bad_method": "attack", "odd_method": "attack", "probe_path": "attack", "admin_probe": "attack", "injection": "attack",
	"referer_unseen": "wander", "post_cold": "wander", "no_subresources": "wander", "wander": "wander", "wander_many": "wander",
	"many_404": "wander", "many_404_heavy": "wander", "too_fast": "wander",
	"login_cold": "login", "login_cold_surge": "login", "login_rate": "login",
}

// filterBySwitch は切ってある守りの理由を外す。状態（見せたリンクなど）は切っていても覚え続けるので、
// 入れ直したときにすぐ正しく効く。
func (e *Engine) filterBySwitch(sig []Signal) []Signal {
	sw := e.opt.Switches
	out := sig[:0]
	for _, x := range sig {
		g := signalGroup[x.Name]
		if g == "" && x.Kind == Static {
			g = "browser"
		}
		on := true
		switch g {
		case "browser":
			on = sw.Browser.Load()
		case "wander":
			on = sw.Wander.Load()
		case "attack":
			on = sw.Attack.Load()
		case "login":
			on = sw.Login.Load()
		}
		if on {
			out = append(out, x)
		}
	}
	return out
}

// strongSignals は IP ごと締め出してよい、はっきりした攻撃。
var strongSignals = map[string]bool{
	"probe_path": true, "injection": true, "bad_method": true, "attack_tool": true, "fake_good_bot": true,
}

func hasStrong(sig []Signal) bool {
	for _, s := range sig {
		if strongSignals[s.Name] || strings.HasPrefix(s.Name, "vaccine:") {
			return true
		}
	}
	return false
}

func sumScore(s []Signal) int {
	n := 0
	for _, x := range s {
		n += x.Score
	}
	return n
}

func (e *Engine) finish(c *Client, d Decision, now time.Time, static, reqBehavior int, ip string, force, crossSite bool) Decision {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.behaviorAt.IsZero() {
		c.behavior *= math.Pow(0.5, now.Sub(c.behaviorAt).Seconds()/behaviorHalf.Seconds())
	}
	c.behaviorAt = now
	c.lastSeen = now
	strong := force || hasStrong(d.Signals)

	d.Static = static
	if crossSite && strong {
		// ほかのサイトから送らされた、はっきりした攻撃：そのリクエストは必ず止めるが、相手にも IP にも
		// 記録を残さない（点数を積まない・締め出しに数えない）。見た人が巻き込まれないようにするため。
		// 攻撃する側がこのヘッダーを自分で付けても、得をするのは「締め出されない」ことだけで、1 つも通らない。
		d.Behavior = int(math.Round(c.behavior)) + reqBehavior
		d.Total = d.Static + d.Behavior
		d.Block, d.Strong = true, true
		return d
	}
	c.behavior += float64(reqBehavior)
	d.Behavior = int(math.Round(c.behavior))
	d.Total = d.Static + d.Behavior
	d.Block = force || d.Total >= e.opt.BlockScore
	ipStrong := 0
	if strong {
		c.lastStrong = now
		d.Strong = true
		if d.Block && e.opt.BanAfterBlocks > 0 {
			ipStrong = e.store.AddStrongBlock(ip, now) // User-Agent を変えながらの攻撃も、IP で数える
		}
	}
	if ipStrong >= e.opt.BanAfterBlocks && e.opt.BanAfterBlocks > 0 {
		e.store.Ban(ip, now.Add(e.opt.BanDuration))
		e.store.ResetStrongBlocks(ip)
		c.blocks = c.blocks[:0]
		d.BanScope, d.NewBan = "ip", true
		return d
	}
	if d.Block && e.opt.BanAfterBlocks > 0 {
		kept := c.blocks[:0]
		for _, t := range c.blocks {
			if now.Sub(t) < blockMemory {
				kept = append(kept, t)
			}
		}
		c.blocks = append(kept, now)
		if len(c.blocks) >= e.opt.BanAfterBlocks {
			// IP ごと締め出すのは、はっきりした攻撃（ワクチン・決まりの「止める」、/.env などの探り、攻撃の書き方）の
			// ときだけ。スマホの回線などは 1 つの IP を大勢で使うので、ほかの人まで巻き込まないようにする。
			if !c.lastStrong.IsZero() && now.Sub(c.lastStrong) < blockMemory {
				e.store.Ban(ip, now.Add(e.opt.BanDuration))
				e.store.ResetStrongBlocks(ip)
				d.BanScope = "ip"
			} else {
				c.bannedUntil = now.Add(e.opt.BanDuration)
				d.BanScope = "client"
			}
			c.blocks = c.blocks[:0]
			d.NewBan = true
		}
	}
	return d
}

// behaviorSignals は相手のこれまでの動きを見る（c.mu を持った状態で呼ぶ）。
func (e *Engine) behaviorSignals(c *Client, in Input, path string, now time.Time) []Signal {
	r := in.R
	var s []Signal
	add := func(name string, score int) { s = append(s, Signal{name, score, Behavior}) }

	switch {
	case r.Method == "TRACE" || r.Method == "TRACK" || r.Method == "DEBUG" || r.Method == "CONNECT":
		add("bad_method", 20)
	case !standardMethods[r.Method]:
		add("odd_method", 6)
	}

	known := e.known.Has(in.Host, path)
	nav := isNavigation(r)
	// ページの部品（画像・CSS・JS など）を取りに来たものは、ページを開いた人のブラウザが自動で取るので
	// 「探り」「見ていないページから」は数えない（1 ページで点数がたまって本物の人を止めないように）。
	// /.env などはっきりした探り・攻撃の書き方はそのまま数える。
	softOK := nav && !isAssetPath(path)
	if IsHardProbe(path) {
		add("probe_path", 12) // 正当な用途の無い場所（/.env など）は 1 回で止める
	} else if softOK && hasSegmentPrefixFold(path, softProbes) && !known && !e.isLoginPath(path) &&
		!(e.known.IsWordPress(in.Host) && isWordPressPath(path)) {
		add("admin_probe", 6)
	}
	if hasInjection(r) {
		add("injection", 8)
	}

	hadHistory := len(c.recent) > 0
	key := in.Host + path
	_, linked := c.linked[key]
	unlinked := nav && !linked && !known && !isEntryPath(path)

	// 見ていないページから来たと名乗る（Referer の偽装）
	if ref := r.Referer(); ref != "" && hadHistory && softOK {
		if u, err := url.Parse(ref); err == nil && sameHost(u.Host, in.Host) {
			rp := u.Path
			if rp == "" {
				rp = "/"
			}
			_, seen := c.requested[in.Host+rp]
			if !seen && !e.known.Has(in.Host, rp) && !isEntryPath(rp) {
				add("referer_unseen", 2)
			}
		}
	}

	// ページを一度も見ずに、Cookie も Referer も無くいきなり送信
	if r.Method == "POST" && c.htmlPages == 0 && r.Header.Get("Cookie") == "" && r.Referer() == "" {
		add("post_cold", 4)
	}

	if r.Method == "POST" && e.isLoginPath(path) {
		// ログイン画面（そのフォームの送信先）を見せていない相手が、いきなりログインを送ってくる。
		// 分散した総当たりはこの形になる。サイト全体でログイン送信が急に増えているときは即座に止める。
		surge := e.opt.LoginSurgePerMin > 0 && e.login.add(now) >= e.opt.LoginSurgePerMin
		_, sawForm := c.linked[key]
		_, sawPage := c.requested[key]
		if !sawForm && !sawPage {
			if surge {
				add("login_cold_surge", 12)
			} else {
				add("login_cold", 6)
			}
		}
		kept := c.loginPosts[:0]
		for _, t := range c.loginPosts {
			if now.Sub(t) < 10*time.Minute {
				kept = append(kept, t)
			}
		}
		c.loginPosts = append(kept, now)
		// User-Agent を変えると別の相手になるので、IP でも数える（上限は相手ごとより緩い）
		ipLogins := e.store.AddLogin(in.IP, now)
		if (e.opt.LoginMaxPer10Min > 0 && len(c.loginPosts) > e.opt.LoginMaxPer10Min) ||
			(e.opt.LoginMaxPer10MinIP > 0 && ipLogins > e.opt.LoginMaxPer10MinIP) {
			add("login_rate", 12)
		}
	}

	if nav {
		// HTML ページだけ大量に取り、画像・CSS・JS を一切取らない
		if c.htmlPages >= 15 && c.subres == 0 {
			s = append(s, Signal{"no_subresources", 2, Static})
		}
	} else {
		c.subres++
	}

	if len(c.requested) > maxLinked {
		clear(c.requested)
	}
	c.requested[key] = struct{}{}
	c.recent = append(c.recent, reqRec{at: now, path: path, nav: nav, unlinked: unlinked})
	if len(c.recent) > windowSize {
		c.recent = c.recent[len(c.recent)-windowSize:]
	}

	var nUnlinked, n404, fast int
	for _, rr := range c.recent {
		if rr.unlinked {
			nUnlinked++
		}
		if rr.status == 404 || rr.status == 405 || rr.status == 400 {
			n404++
		}
		if rr.nav && now.Sub(rr.at) < 10*time.Second {
			fast++
		}
	}
	if unlinked {
		switch {
		case nUnlinked >= 8:
			add("wander_many", 6)
		case nUnlinked >= 4:
			add("wander", 3)
		}
	}
	switch {
	case n404 >= 10:
		add("many_404_heavy", 5)
	case n404 >= 5:
		add("many_404", 3)
	}
	// リンクをまとめて新しいタブで開く人もいるので、10 秒で 20 ページ（窓いっぱい）からにする
	if fast >= windowSize {
		add("too_fast", 3)
	}
	return s
}

// Observe は応答を見てから、相手に見せたリンクと応答の状態を覚える。
func (e *Engine) Observe(c *Client, host, path string, status int, isHTML bool, links []string, total int) {
	if c == nil { // 締め出し中・許可した相手は記録しない
		return
	}
	path = pathnorm.Clean(path)
	for i, l := range links {
		links[i] = pathnorm.Clean(l)
	}
	c.mu.Lock()
	for i := len(c.recent) - 1; i >= 0; i-- {
		if c.recent[i].path == path && c.recent[i].status == 0 {
			c.recent[i].status = status
			break
		}
	}
	if isHTML && status == 200 {
		c.htmlPages++
		for _, l := range links {
			c.addLinked(host + l)
		}
	}
	hash := c.keyHash
	c.mu.Unlock()

	for _, l := range links {
		e.known.MarkLinked(host, l)
	}
	if status >= 200 && status < 400 && total < e.opt.BlockScore/2 && !IsHardProbe(path) {
		e.known.MarkServed(host, path, hash)
	}
}

type Stats struct {
	Clients    int                  `json:"clients"`
	KnownPaths int                  `json:"known_paths"`
	Bans       map[string]time.Time `json:"bans"`
	ClientBans map[string]time.Time `json:"client_bans"`
	WordPress  []string             `json:"wordpress_sites"`
}

func (e *Engine) Stats() Stats {
	return Stats{Clients: e.store.Len(), KnownPaths: e.known.Len(), Bans: e.store.Bans(e.now()),
		ClientBans: e.store.ClientBans(e.now()), WordPress: e.known.snapshot().WordPress}
}

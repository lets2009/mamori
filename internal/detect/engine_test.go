package detect

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

const chromeUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36"

type clock struct{ t time.Time }

func (c *clock) now() time.Time      { return c.t }
func (c *clock) add(d time.Duration) { c.t = c.t.Add(d) }

func newTestEngine(res Resolver) (*Engine, *clock) {
	_, tail, _ := net.ParseCIDR("100.64.0.0/10")
	e := New(Options{BlockScore: 12, BanAfterBlocks: 3, BanDuration: 30 * time.Minute,
		MinChromeMajor: 110, MinFirefoxMajor: 100, VerifyGoodBots: true, AllowCIDRs: []*net.IPNet{tail}, Resolver: res})
	c := &clock{t: time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)}
	e.now = c.now
	return e, c
}

// chromeReq は本物の Chrome が HTTPS で送るのと同じ見た目のリクエスト。
func chromeReq(path, dest string) *http.Request {
	r := newReq("GET", "https://example.com"+path, nil)
	r.TLS = &tls.ConnectionState{}
	r.Header.Set("User-Agent", chromeUA)
	r.Header.Set("Accept", "text/html,application/xhtml+xml,*/*;q=0.8")
	r.Header.Set("Accept-Language", "ja,en-US;q=0.9")
	r.Header.Set("Accept-Encoding", "gzip, deflate, br, zstd")
	r.Header.Set("Sec-Ch-Ua", `"Chromium";v="142", "Google Chrome";v="142"`)
	r.Header.Set("Sec-Fetch-Mode", "navigate")
	r.Header.Set("Sec-Fetch-Dest", dest)
	return r
}

var realChromeTLS = &TLSInfo{GREASE: true, ALPN: []string{"h2", "http/1.1"}}

func eval(e *Engine, r *http.Request, ip string, t *TLSInfo) (Decision, *Client) {
	return e.Evaluate(Input{R: r, IP: ip, Host: "example.com", TLS: t})
}

func TestRealBrowserFollowingLinksIsNeverBlocked(t *testing.T) {
	e, clk := newTestEngine(nil)
	var links []string
	for i := range 40 {
		links = append(links, fmt.Sprintf("/articles/%d", i))
	}
	d, c := eval(e, chromeReq("/", "document"), "203.0.113.5", realChromeTLS)
	e.Observe(c, "example.com", "/", 200, true, links, d.Total)
	for _, p := range links {
		clk.add(3 * time.Second)
		d, c = eval(e, chromeReq(p, "document"), "203.0.113.5", realChromeTLS)
		if d.Total != 0 {
			t.Fatalf("%s で点数 %d: %+v", p, d.Total, d.Signals)
		}
		e.Observe(c, "example.com", p, 200, true, links, d.Total)
		clk.add(100 * time.Millisecond)
		d, c = eval(e, chromeReq("/assets/app.css", "style"), "203.0.113.5", realChromeTLS)
		e.Observe(c, "example.com", "/assets/app.css", 200, false, nil, d.Total)
	}
}

func TestScannerIsBlockedQuickly(t *testing.T) {
	e, clk := newTestEngine(nil)
	probes := []string{"/.env", "/wp-login.php", "/phpmyadmin/", "/backup.zip", "/.git/config", "/admin/"}
	blockedAt := -1
	for i, p := range probes {
		r := newReq("GET", "http://example.com"+p, nil)
		r.Header.Set("User-Agent", "python-requests/2.32")
		d, c := e.Evaluate(Input{R: r, IP: "198.51.100.9", Host: "example.com"})
		if c != nil {
			e.Observe(c, "example.com", p, 404, false, nil, d.Total)
		}
		if d.Block && blockedAt < 0 {
			blockedAt = i
		}
		clk.add(200 * time.Millisecond)
	}
	if blockedAt < 0 || blockedAt > 1 {
		t.Fatalf("2 回目までに止まるはず（%d 回目）", blockedAt+1)
	}
	// 3 回止められたので IP ごと締め出し中
	r := newReq("GET", "http://example.com/", nil)
	r.Header.Set("User-Agent", chromeUA)
	if d, _ := e.Evaluate(Input{R: r, IP: "198.51.100.9", Host: "example.com"}); !d.Banned {
		t.Fatal("締め出されているはず")
	}
}

// ブラウザの見た目をきちんと真似ていても、見せていない URL ばかり回ると止まる。
func TestWanderingCrawlerWithPerfectHeadersIsBlocked(t *testing.T) {
	e, clk := newTestEngine(nil)
	d, c := eval(e, chromeReq("/", "document"), "203.0.113.7", realChromeTLS)
	e.Observe(c, "example.com", "/", 200, true, []string{"/about"}, d.Total)
	blocked := false
	for i := range 15 {
		clk.add(1500 * time.Millisecond)
		p := fmt.Sprintf("/guess/%c%d", 'a'+i, i)
		d, c = eval(e, chromeReq(p, "document"), "203.0.113.7", realChromeTLS)
		e.Observe(c, "example.com", p, 404, false, nil, d.Total)
		if d.Block {
			blocked = true
			t.Logf("%d 回目で停止: %+v", i+1, d.Signals)
			break
		}
	}
	if !blocked {
		t.Fatal("迷子のように回る相手が止まらない")
	}
}

func TestChromeUAWithCurlTLSIsBlockedOnFirstRequest(t *testing.T) {
	e, _ := newTestEngine(nil)
	r := newReq("GET", "https://example.com/", nil)
	r.TLS = &tls.ConnectionState{}
	r.Header.Set("User-Agent", chromeUA)
	r.Header.Set("Accept", "*/*")
	d, _ := e.Evaluate(Input{R: r, IP: "198.51.100.20", Host: "example.com", TLS: &TLSInfo{ALPN: []string{"http/1.1"}}})
	if !d.Block {
		t.Fatalf("Chrome を名乗る curl は止まるはず: %d %+v", d.Total, d.Signals)
	}
}

// 会社の TLS 検査プロキシ越しの本物の Chrome（TLS の癖だけ違う）は、何回来ても止めない。
func TestCorporateProxyChromeIsNotBlocked(t *testing.T) {
	e, clk := newTestEngine(nil)
	links := []string{"/a", "/b", "/c"}
	mitm := &TLSInfo{ALPN: []string{"http/1.1"}}
	for i := range 60 {
		p := links[i%3]
		if i == 0 {
			p = "/"
		}
		d, c := eval(e, chromeReq(p, "document"), "203.0.113.30", mitm)
		if d.Block {
			t.Fatalf("%d 回目で止まった: %+v", i, d.Signals)
		}
		e.Observe(c, "example.com", p, 200, true, links, d.Total)
		clk.add(5 * time.Second)
	}
}

func TestAllowlistedMonitorIsNotScored(t *testing.T) {
	e, _ := newTestEngine(nil)
	r := newReq("GET", "http://example.com/.env", nil)
	r.Header.Set("User-Agent", "curl/8.5")
	if d, _ := e.Evaluate(Input{R: r, IP: "100.101.102.103", Host: "example.com"}); d.Total != 0 || !d.Allowlisted {
		t.Fatalf("許可した IP は数えない: %+v", d)
	}
}

type fakeResolver struct{ ptr map[string][]string }

func (f fakeResolver) LookupAddr(_ context.Context, a string) ([]string, error) { return f.ptr[a], nil }
func (f fakeResolver) LookupHost(_ context.Context, h string) ([]string, error) {
	for ip, names := range f.ptr {
		for _, n := range names {
			if n == h || n == h+"." {
				return []string{ip}, nil
			}
		}
	}
	return nil, nil
}

func TestGoodBotVerification(t *testing.T) {
	e, _ := newTestEngine(fakeResolver{ptr: map[string][]string{"66.249.66.1": {"crawl-66-249-66-1.googlebot.com."}}})
	ua := "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
	r := newReq("GET", "http://example.com/x/y", nil)
	r.Header.Set("User-Agent", ua)
	if d, _ := e.Evaluate(Input{R: r, IP: "66.249.66.1", Host: "example.com"}); !d.VerifiedBot || d.Block {
		t.Fatalf("本物の Googlebot は通す: %+v", d)
	}
	if d, _ := e.Evaluate(Input{R: r, IP: "198.51.100.77", Host: "example.com"}); !d.Block {
		t.Fatalf("偽の Googlebot は止める: %+v", d)
	}
}

func TestPostWithoutVisitingAndInjection(t *testing.T) {
	e, _ := newTestEngine(nil)
	r := newReq("GET", "http://example.com/search?q=1%27%20UNION%20SELECT%20password%20FROM%20users", nil)
	r.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0")
	r.Header.Set("Accept", "*/*")
	r.Header.Set("Accept-Language", "ja")
	r.Header.Set("Accept-Encoding", "gzip")
	d, _ := e.Evaluate(Input{R: r, IP: "198.51.100.40", Host: "example.com"})
	if !hasSignal(d, "injection") {
		t.Fatalf("SQL インジェクションを見つけるはず: %+v", d.Signals)
	}
}

func hasSignal(d Decision, name string) bool {
	for _, s := range d.Signals {
		if s.Name == name {
			return true
		}
	}
	return false
}

func TestPathTemplate(t *testing.T) {
	cases := map[string]string{
		"/items/123": "/items/{n}",
		"/u/0f8fad5b-d9cb-469f-a165-70867728950e/edit": "/u/{id}/edit",
		"/about": "/about",
	}
	for in, want := range cases {
		if got := PathTemplate(in); got != want {
			t.Errorf("%s → %s（期待 %s）", in, got, want)
		}
	}
}

func TestExtractLinks(t *testing.T) {
	doc := `<html><head><link rel="stylesheet" href="/css/a.css"><script src="js/app.js"></script>
<meta http-equiv="refresh" content="5; url=/next"></head><body>
<a href="/news/1?x=1#top">n</a><a href="https://example.com/abs">abs</a><a href="https://other.example/x">ext</a>
<a href="mailto:a@b">m</a><img srcset="/img/a.png 1x, /img/a@2x.png 2x"><form action="/contact" method="post"></form>
</body></html>`
	base, _ := url.Parse("https://example.com/dir/page")
	got := map[string]bool{}
	for _, l := range ExtractLinks([]byte(doc), base) {
		got[l] = true
	}
	for _, w := range []string{"/css/a.css", "/dir/js/app.js", "/next", "/news/1", "/abs", "/img/a.png", "/img/a@2x.png", "/contact"} {
		if !got[w] {
			t.Errorf("%s が取れていない（%v）", w, got)
		}
	}
	if got["/x"] {
		t.Error("他サイトのリンクは入れない")
	}
}

func TestParseUA(t *testing.T) {
	cases := []struct {
		ua    string
		fam   Family
		major int
	}{
		{chromeUA, FamChromium, 142},
		{"Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1", FamSafari, 18},
		{"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15", FamSafari, 17},
		{"Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0", FamFirefox, 140},
		{"Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/26.0 Chrome/122.0 Mobile Safari/537.36", FamOther, 0},
		{"curl/8.5.0", FamOther, 0},
	}
	for _, c := range cases {
		u := ParseUA(c.ua)
		if u.Family != c.fam || u.Major != c.major {
			t.Errorf("%s → %v %d", c.ua, u.Family, u.Major)
		}
	}
}

// newReq は実際のサーバーに届くのと同じ形（RequestURI がパス）のリクエストを作る。
func newReq(method, target string, body io.Reader) *http.Request {
	r := httptest.NewRequest(method, target, body)
	r.RequestURI = r.URL.RequestURI()
	return r
}

func loginEngine() (*Engine, *clock) {
	e, c := newTestEngine(nil)
	e.opt.LoginPaths = []string{"/admins/login"}
	e.opt.LoginMaxPer10Min = 10
	e.opt.LoginSurgePerMin = 60
	return e, c
}

func loginPost(cookie bool) *http.Request {
	r := chromeReq("/admins/login", "document")
	r.Method = "POST"
	if cookie {
		r.Header.Set("Cookie", "sid=1")
		r.Header.Set("Referer", "https://example.com/admins/login")
	}
	return r
}

// 12/3 の第 2 波の形：約 900 の IP が、ログイン画面を見ずに 1 回ずつ送ってくる。
func TestDistributedLoginBruteForce(t *testing.T) {
	e, clk := loginEngine()
	blocked := 0
	for i := range 200 {
		ip := fmt.Sprintf("198.18.%d.%d", i/250, i%250+1)
		d, _ := eval(e, loginPost(false), ip, realChromeTLS)
		if d.Block {
			blocked++
		}
		clk.add(200 * time.Millisecond) // 1 分に 300 回
	}
	if blocked < 140 {
		t.Fatalf("急増してからは止めるはず（200 回中 %d 回）", blocked)
	}

	// 同じ急増の最中でも、ログイン画面を見てから送る本物の利用者は止めない
	d, c := eval(e, chromeReq("/admins/login", "document"), "203.0.113.50", realChromeTLS)
	e.Observe(c, "example.com", "/admins/login", 200, true, []string{"/admins/login"}, d.Total)
	clk.add(8 * time.Second)
	if d, _ := eval(e, loginPost(true), "203.0.113.50", realChromeTLS); d.Block || d.Total != 0 {
		t.Fatalf("本物の利用者を止めた: %+v", d.Signals)
	}
}

func TestLoginFewColdPostsAreNotBlockedWithoutSurge(t *testing.T) {
	e, clk := loginEngine()
	for i := range 10 {
		d, _ := eval(e, loginPost(false), fmt.Sprintf("198.18.0.%d", i+1), realChromeTLS)
		if d.Block {
			t.Fatalf("急増していないときは 1 回だけでは止めない: %+v", d.Signals)
		}
		clk.add(30 * time.Second)
	}
}

func TestLoginRatePerClient(t *testing.T) {
	e, clk := loginEngine()
	d, c := eval(e, chromeReq("/admins/login", "document"), "203.0.113.60", realChromeTLS)
	e.Observe(c, "example.com", "/admins/login", 200, true, []string{"/admins/login"}, d.Total)
	for i := range 11 {
		clk.add(20 * time.Second)
		d, _ = eval(e, loginPost(true), "203.0.113.60", realChromeTLS)
		if d.Block != (i == 10) {
			t.Fatalf("%d 回目: block=%v %+v", i+1, d.Block, d.Signals)
		}
	}
}

const iphoneUA = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.7 Mobile/15E148 Safari/604.1"

func iphoneReq(path, dest, referer string) *http.Request {
	r := newReq("GET", "https://example.com"+path, nil)
	r.Header.Set("User-Agent", iphoneUA)
	r.Header.Set("Accept", "*/*")
	r.Header.Set("Accept-Language", "ja-JP,ja;q=0.9")
	r.Header.Set("Accept-Encoding", "gzip, deflate, br")
	r.Header.Set("Sec-Fetch-Mode", "no-cors")
	r.Header.Set("Sec-Fetch-Dest", dest)
	if referer != "" {
		r.Header.Set("Referer", referer)
	}
	return r
}

// 12/07 本番で起きた誤検知：mamori が再起動していた間にページを開いた人の、
// 画像・CSS・JS（WordPress の /wp-includes/・/wp-content/plugins/）で点数がたまり「止めるはず」になった。
func TestPageAssetsDoNotAddUpForRealPerson(t *testing.T) {
	e, clk := newTestEngine(nil)
	ref := "https://example.com/gikai/fukui-mihama/"
	assets := []struct{ p, dest string }{
		{"/wp-includes/js/dist/hooks.min.js", "script"}, {"/wp-content/uploads/blocksy/css/global.css", "style"},
		{"/wp-includes/js/dist/i18n.min.js", "script"}, {"/wp-content/plugins/contact-form-7/includes/css/styles.css", "style"},
		{"/wp-content/themes/blocksy/static/bundle/main.js", "script"}, {"/wp-content/plugins/contact-form-7/includes/js/index.js", "script"},
		{"/wp-content/uploads/2026/11/locoban-site-icon-150x150.png", "image"}, {"/wp-includes/css/dist/block-library/style.min.css", "style"},
	}
	for round := 0; round < 3; round++ { // 3 ページぶん
		for _, a := range assets {
			d, c := e.Evaluate(Input{R: iphoneReq(a.p, a.dest, ref), IP: "111.188.72.122", Host: "example.com", TLS: &TLSInfo{GREASE: true, ALPN: []string{"h2"}}, Secure: true})
			if d.Total != 0 || d.Block {
				t.Fatalf("%s で点数 %d: %+v", a.p, d.Total, d.Signals)
			}
			e.Observe(c, "example.com", a.p, 200, false, nil, d.Total)
			clk.add(30 * time.Millisecond)
		}
		clk.add(20 * time.Second)
	}
}

// 部品に見せかけても、ブラウザでない相手が /wp-content/plugins/ を探りに来たら数える（WordPress でないサイト）。
func TestPluginProbeByBotStillCounts(t *testing.T) {
	e, _ := newTestEngine(nil)
	r := newReq("GET", "http://example.com/wp-content/plugins/revslider/readme.txt", nil)
	r.Header.Set("User-Agent", "Mozilla/5.0 zgrab")
	d, _ := e.Evaluate(Input{R: r, IP: "198.51.100.5", Host: "example.com"})
	if !hasSignal(d, "admin_probe") {
		t.Fatalf("WordPress でないサイトへのプラグインの探り: %+v", d.Signals)
	}
	// WordPress のサイトなら /wp-admin などは普通
	e.MarkWordPress("wp.example")
	r = newReq("GET", "http://wp.example/wp-admin/", nil)
	r.Header.Set("User-Agent", chromeUA)
	if d, _ := e.Evaluate(Input{R: r, IP: "203.0.113.70", Host: "wp.example"}); hasSignal(d, "admin_probe") {
		t.Fatalf("WordPress のサイトの /wp-admin を探りと数えた: %+v", d.Signals)
	}
}

// 回遊だけで止まった相手は、その相手だけ締め出す（同じ IP のほかの人は巻き込まない）。
func TestSoftBanIsPerClient(t *testing.T) {
	e, clk := newTestEngine(nil)
	ip := "111.188.72.200" // スマホの回線（大勢で 1 つの IP）
	for i := range 40 {
		p := fmt.Sprintf("/guess/%d", i)
		d, c := eval(e, chromeReq(p, "document"), ip, realChromeTLS)
		e.Observe(c, "example.com", p, 404, false, nil, d.Total)
		clk.add(1500 * time.Millisecond)
	}
	if bans := e.Stats(); len(bans.ClientBans) != 1 || len(bans.Bans) != 0 {
		t.Fatalf("その相手だけを締め出すはず: ip=%v client=%v", bans.Bans, bans.ClientBans)
	}
	// 同じ IP の別の人（別のブラウザ）は通る
	other := iphoneReq("/", "document", "")
	if d, _ := e.Evaluate(Input{R: other, IP: ip, Host: "example.com", Secure: true, TLS: &TLSInfo{GREASE: true}}); d.Banned {
		t.Fatal("同じ IP のほかの人まで締め出した")
	}
}

func TestLearnedPathsSurviveRestart(t *testing.T) {
	dir := t.TempDir()
	e, _ := newTestEngine(nil)
	e.opt.LearnPath = dir + "/known.json"
	d, c := eval(e, chromeReq("/", "document"), "203.0.113.5", realChromeTLS)
	e.Observe(c, "example.com", "/", 200, true, []string{"/news/1", "/news/2"}, d.Total)
	e.MarkWordPress("example.com")
	if err := e.SaveLearned(); err != nil {
		t.Fatal(err)
	}
	e2, _ := newTestEngine(nil) // 再起動
	e2.opt.LearnPath = dir + "/known.json"
	if n, err := e2.LoadLearned(); err != nil || n < 1 { // /news/1 と /news/2 は /news/{n} の 1 件
		t.Fatalf("読めない: %d %v", n, err)
	}
	if !e2.known.Has("example.com", "/news/99") || !e2.known.IsWordPress("example.com") {
		t.Fatal("覚えたことが再起動で消えた")
	}
}

func TestSearchCrawlersAndCrawlFiles(t *testing.T) {
	e, clk := newTestEngine(nil)
	for i := range 30 { // ChatGPT の検索のロボットが見せていないページを回っても止めない
		r := newReq("GET", fmt.Sprintf("http://example.com/giin/x/%d/", i), nil)
		r.Header.Set("User-Agent", "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; OAI-SearchBot/1.3; +https://openai.com/searchbot")
		d, c := e.Evaluate(Input{R: r, IP: "20.0.0.9", Host: "example.com"})
		e.Observe(c, "example.com", r.URL.Path, 200, true, nil, d.Total)
		if d.Block {
			t.Fatalf("%d 回目で止めた: %+v", i, d.Signals)
		}
		clk.add(2 * time.Second)
	}
	// 名乗っていても /.env を探れば止める
	r := newReq("GET", "http://example.com/.env", nil)
	r.Header.Set("User-Agent", "OAI-SearchBot/1.3")
	if d, _ := e.Evaluate(Input{R: r, IP: "20.0.0.10", Host: "example.com"}); !d.Block {
		t.Fatal("検索のロボットを名乗っても /.env は止める")
	}
	for p, want := range map[string]bool{"/robots.txt": true, "/sitemap_index.xml": true, "/wp-sitemap-posts-post-1.xml": true,
		"/.well-known/security.txt": true, "/sitemap/": false, "/robots.txt.bak": false} {
		if IsCrawlControlPath(p) != want {
			t.Errorf("%s: %v のはず", p, want)
		}
	}
}

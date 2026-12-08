package proxy

import (
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"mamori/internal/rules"
)

const chromeUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36"

var tokRe = regexp.MustCompile(`name="t" value="([^"]+)"`)

// browserClient はブラウザのつもりの相手（cookie を覚え、転送は追わない）。
func browserClient() *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func browse(t *testing.T, c *http.Client, fs *httptest.Server, path string) (int, string) {
	req, _ := http.NewRequest("GET", fs.URL+path, nil)
	req.Host = "example.com"
	req.Header.Set("User-Agent", ffUA)
	req.Header.Set("Accept", "text/html,*/*;q=0.8")
	req.Header.Set("Accept-Language", "ja")
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 64<<10)
	n, _ := resp.Body.Read(b)
	resp.Body.Close()
	return resp.StatusCode, string(b[:n])
}

func challengeFront(t *testing.T) (*httptest.Server, *Server) {
	fs, srv := front(t, "enforce")
	if err := srv.EnableChallenge("", 8); err != nil { // 試験は軽く（8 ビット）
		t.Fatal(err)
	}
	return fs, srv
}

// 見せていない URL ばかり回る相手には、止める代わりに確認画面。解けば通れる。
func TestChallengeInsteadOfBlockAndPass(t *testing.T) {
	fs, srv := challengeFront(t)
	c := browserClient()
	var page string
	for i := 0; i < 20; i++ {
		code, body := browse(t, c, fs, fmt.Sprintf("/p/%d", 100+i)) // 見せていないページ
		if code == 403 {
			if !strings.Contains(body, "確認しています") {
				t.Fatalf("止めるのではなく確認画面のはず: %.80s", body)
			}
			page = body
			break
		}
	}
	m := tokRe.FindStringSubmatch(page)
	if m == nil {
		t.Fatal("確認画面に出題が無い")
	}
	tok := m[1]
	ans := Solve(tok, 8)

	// 答えを送ると通行証と元のページへの転送
	form := url.Values{"t": {tok}, "a": {strconv.FormatUint(ans, 10)}}
	req, _ := http.NewRequest("POST", fs.URL+verifyPath, strings.NewReader(form.Encode()))
	req.Host = "example.com"
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", ffUA)
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 303 || !strings.HasPrefix(resp.Header.Get("Location"), "/p/") {
		t.Fatalf("答えのあとの転送: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	// 通行証の cookie を、転送先と同じ Host で使えるように付け直す
	var pass *http.Cookie
	for _, ck := range resp.Cookies() {
		if ck.Name == passCookie {
			pass = ck
		}
	}
	if pass == nil {
		t.Fatal("通行証が無い")
	}
	c.Jar.SetCookies(mustURL(fs.URL), []*http.Cookie{pass})

	// 通ったあとは、見せていないページを回っても通す
	for i := 0; i < 15; i++ {
		if code, _ := browse(t, c, fs, fmt.Sprintf("/p/%d", 200+i)); code != 200 {
			rec := srv.stats.Snapshot().Recent[0]
			t.Fatalf("通行証があるのに %d: %s %+v bans=%v", code, rec.Action, rec.Signals, srv.engine.Stats())
		}
	}
	// でも、はっきりした攻撃は通行証があっても止める
	if code, body := browse(t, c, fs, "/.env"); code != 403 || !strings.Contains(body, "アクセスできません") {
		t.Fatalf("通行証があっても /.env は止める: %d", code)
	}
}

func TestChallengeAnswerMustBeRight(t *testing.T) {
	fs, srv := challengeFront(t)
	tok := srv.chal.sign(challengeToken{N: "x", T: time.Now().Unix(), B: 8, K: clientBind("127.0.0.1", ffUA), U: "/"})
	post := func(tok, ans, ua string) int {
		form := url.Values{"t": {tok}, "a": {ans}}
		req, _ := http.NewRequest("POST", fs.URL+verifyPath, strings.NewReader(form.Encode()))
		req.Host = "example.com"
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("User-Agent", ua)
		resp, err := browserClient().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode
	}
	good := strconv.FormatUint(Solve(tok, 8), 10)
	bad := "0"
	if Solve(tok, 8) == 0 {
		bad = "1"
	}
	if post(tok, bad, ffUA) != 403 {
		t.Error("違う答えを通した")
	}
	if post(tok, good, chromeUA) != 403 {
		t.Error("別のブラウザ（User-Agent）で使い回せた")
	}
	forged := strings.Replace(tok, ".", "x.", 1)
	if post(forged, good, ffUA) != 403 {
		t.Error("書き換えた出題を通した")
	}
	old := srv.chal.sign(challengeToken{N: "y", T: time.Now().Add(-time.Hour).Unix(), B: 8, K: clientBind("127.0.0.1", ffUA), U: "/"})
	if post(old, strconv.FormatUint(Solve(old, 8), 10), ffUA) != 403 {
		t.Error("期限切れの出題を通した")
	}
	weak := srv.chal.sign(challengeToken{N: "z", T: time.Now().Unix(), B: 1, K: clientBind("127.0.0.1", ffUA), U: "/"})
	if post(weak, strconv.FormatUint(Solve(weak, 1), 10), ffUA) != 403 {
		t.Error("軽すぎる出題を通した")
	}
	if post(tok, good, ffUA) != 303 {
		t.Error("正しい答えが通らない")
	}
}

func TestPassCookieIsBound(t *testing.T) {
	c, _ := newChallenger("", 8)
	tok := c.sign(passToken{K: clientBind("203.0.113.5", ffUA), E: time.Now().Add(time.Hour).Unix()})
	req := func(ua string) *http.Request {
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set("User-Agent", ua)
		r.AddCookie(&http.Cookie{Name: passCookie, Value: tok})
		return r
	}
	if !c.Passed(req(ffUA), "203.0.113.77") {
		t.Error("同じ網（/24）・同じブラウザなら通す（スマホの IP が少し変わっても）")
	}
	if c.Passed(req(ffUA), "198.51.100.5") {
		t.Error("別の網で使い回せた")
	}
	if c.Passed(req(chromeUA), "203.0.113.5") {
		t.Error("別のブラウザで使い回せた")
	}
	c2, _ := newChallenger("", 8) // 鍵が違えば無効
	if c2.Passed(req(ffUA), "203.0.113.5") {
		t.Error("別の鍵の通行証が通った")
	}
}

// 決まりの action: challenge（たとえば管理画面には確認画面を出す）
func TestRuleChallenge(t *testing.T) {
	fs, srv := challengeFront(t)
	set, err := rules.New([]*rules.Rule{{ID: "admin-check", Name: "管理画面は確認", Action: rules.Challenge,
		Cond: rules.Cond{PathPrefix: "/p"}}}, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	srv.rules = set
	if code, body := browse(t, browserClient(), fs, "/p/1"); code != 403 || !strings.Contains(body, "確認しています") {
		t.Fatalf("決まりの確認画面が出ない: %d", code)
	}
	if code, _ := browse(t, browserClient(), fs, "/"); code != 200 {
		t.Fatalf("決まりに当たらない所は通す: %d", code)
	}
}

// ページの表示でない送信（POST）には確認画面を出せないので、今までどおり止める。
func TestNoChallengeForPost(t *testing.T) {
	fs, _ := challengeFront(t)
	var last int
	for i := 0; i < 6; i++ {
		resp, _ := post(t, fs, "/.git/config", "text/plain", "x")
		last = resp.StatusCode
	}
	if last != 403 {
		t.Fatalf("POST は止める: %d", last)
	}
}

// 12/09 本番：Edge の人のブラウザが裏で取ったサイトのアイコン（Accept などが無い）に確認画面を出していた。
func TestAssetsAreNeverChallenged(t *testing.T) {
	fs, _ := challengeFront(t)
	for i := 0; i < 8; i++ {
		req, _ := http.NewRequest("GET", fs.URL+"/wp-content/uploads/2026/11/locoban-site-icon-300x300.png", nil)
		req.Host = "example.com"
		req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36 Edg/158.0.0.0")
		resp, err := browserClient().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode == 403 {
			t.Fatalf("%d 回目：画像に確認画面・止めるを出した", i+1)
		}
	}
	// 画像のふりをした探り（/.env.png ではなく、はっきりした攻撃）は止める
	if code, _ := browse(t, browserClient(), fs, "/wp-config.php.bak"); code != 403 {
		t.Fatalf("バックアップの探りは止める: %d", code)
	}
}

package proxy

import (
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

func authAdmin(t *testing.T, password string) (*httptest.Server, *Server) {
	_, srv := front(t, "observe")
	if password != "" {
		h, _ := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
		srv.cfg.AdminPasswordHash = string(h)
	}
	as := httptest.NewServer(AdminHandler(srv, srv.engine))
	t.Cleanup(as.Close)
	return as, srv
}

func noRedirect() *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func TestAdminLogin(t *testing.T) {
	as, _ := authAdmin(t, "correct horse battery")
	c := noRedirect()

	// ログイン前：画面はログインへ、API は 401、/health は見える
	if resp, _ := c.Get(as.URL + "/"); resp.StatusCode != 303 || resp.Header.Get("Location") != "/login" {
		t.Fatalf("ログイン前の画面: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	if resp, _ := c.Get(as.URL + "/stats"); resp.StatusCode != 401 {
		t.Fatalf("ログイン前の /stats: %d", resp.StatusCode)
	}
	req, _ := http.NewRequest("POST", as.URL+"/api/set", strings.NewReader(`{"kind":"mode","value":"enforce"}`))
	req.Header.Set("Content-Type", "application/json")
	if resp, _ := c.Do(req); resp.StatusCode != 401 {
		t.Fatalf("ログイン前の書き換え: %d", resp.StatusCode)
	}
	if resp, _ := c.Get(as.URL + "/health"); resp.StatusCode != 200 {
		t.Fatalf("/health はログインなしで見えるはず: %d", resp.StatusCode)
	}

	// まちがい → 401、正しい → 画面へ
	if resp, _ := c.PostForm(as.URL+"/login", url.Values{"password": {"wrong"}}); resp.StatusCode != 401 {
		t.Fatalf("まちがったパスワード: %d", resp.StatusCode)
	}
	resp, _ := c.PostForm(as.URL+"/login", url.Values{"password": {"correct horse battery"}})
	if resp.StatusCode != 303 {
		t.Fatalf("正しいパスワード: %d", resp.StatusCode)
	}
	if resp, _ := c.Get(as.URL + "/"); resp.StatusCode != 200 {
		t.Fatalf("ログイン後の画面: %d", resp.StatusCode)
	}
	ck := c.Jar.Cookies(mustURL(as.URL))
	if len(ck) != 1 || ck[0].Name != sessionCookie {
		t.Fatalf("セッションの cookie: %v", ck)
	}

	// ログアウトすると見られない
	c.Post(as.URL+"/logout", "", nil)
	if resp, _ := c.Get(as.URL + "/"); resp.StatusCode != 303 {
		t.Fatalf("ログアウト後: %d", resp.StatusCode)
	}
	// 古い cookie を持ち出しても使えない
	c2 := noRedirect()
	c2.Jar.SetCookies(mustURL(as.URL), ck)
	if resp, _ := c2.Get(as.URL + "/"); resp.StatusCode != 303 {
		t.Fatalf("ログアウトした cookie が使えた: %d", resp.StatusCode)
	}
}

func TestAdminLoginLockout(t *testing.T) {
	as, _ := authAdmin(t, "correct horse battery")
	c := noRedirect()
	for i := 0; i < failLimit; i++ {
		c.PostForm(as.URL+"/login", url.Values{"password": {"guess"}})
	}
	// 5 回まちがえたあとは、正しいパスワードでも受け付けない
	if resp, _ := c.PostForm(as.URL+"/login", url.Values{"password": {"correct horse battery"}}); resp.StatusCode != 429 {
		t.Fatalf("総当たりの止め: %d", resp.StatusCode)
	}
	// ほかのサイトからのログインは断る
	req, _ := http.NewRequest("POST", as.URL+"/login", strings.NewReader("password=x"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	if resp, _ := c.Do(req); resp.StatusCode != 403 {
		t.Fatalf("別サイトからのログイン: %d", resp.StatusCode)
	}
}

func TestAdminWithoutPasswordOnlyLoopback(t *testing.T) {
	_, srv := front(t, "observe")
	h := AdminHandler(srv, srv.engine)
	for _, tc := range []struct {
		remote string
		want   int
	}{{"127.0.0.1:5000", 200}, {"[::1]:5000", 200}, {"172.18.0.3:5000", 403}, {"100.100.1.2:5000", 403}} {
		r := httptest.NewRequest("GET", "http://127.0.0.1:9900/", nil)
		r.RemoteAddr = tc.remote
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Errorf("パスワードなしで %s から: %d（期待 %d）", tc.remote, w.Code, tc.want)
		}
	}
}

func mustURL(s string) *url.URL {
	u, _ := url.Parse(s)
	return u
}

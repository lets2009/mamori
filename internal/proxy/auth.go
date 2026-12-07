package proxy

import (
	"crypto/rand"
	"encoding/hex"
	"html/template"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
)

const (
	sessionCookie = "mamori_session"
	sessionTTL    = 12 * time.Hour
	failWindow    = 15 * time.Minute
	failLimit     = 5
)

// adminAuth は管理画面のログイン。
//   - パスワード（bcrypt）を設定していれば、ログインした人だけが見る・変えられる。
//   - 設定していなければ、同じ機械（127.0.0.1・::1）からだけ開ける（ほかの機械やコンテナからは断る）。
//   - 15 分に 5 回まちがえたら、しばらくログインを受け付けない（総当たり対策）。
type adminAuth struct {
	hash     []byte
	mu       sync.Mutex
	sessions map[string]time.Time // 合言葉 → 期限
	fails    []time.Time
	now      func() time.Time
}

func newAdminAuth(hash string) *adminAuth {
	return &adminAuth{hash: []byte(hash), sessions: map[string]time.Time{}, now: time.Now}
}

func (a *adminAuth) enabled() bool { return len(a.hash) > 0 }

func isLoopback(r *http.Request) bool {
	h, _, _ := net.SplitHostPort(r.RemoteAddr)
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func (a *adminAuth) valid(r *http.Request) bool {
	c, err := r.Cookie(sessionCookie)
	if err != nil || c.Value == "" {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	exp, ok := a.sessions[c.Value]
	if !ok {
		return false
	}
	if a.now().After(exp) {
		delete(a.sessions, c.Value)
		return false
	}
	return true
}

// locked は失敗が続いて受け付けを止めているか（止めている残り時間）。
func (a *adminAuth) locked() time.Duration {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	kept := a.fails[:0]
	for _, t := range a.fails {
		if now.Sub(t) < failWindow {
			kept = append(kept, t)
		}
	}
	a.fails = kept
	if len(a.fails) >= failLimit {
		return failWindow - now.Sub(a.fails[0])
	}
	return 0
}

func (a *adminAuth) login(w http.ResponseWriter, r *http.Request, password string) bool {
	if bcrypt.CompareHashAndPassword(a.hash, []byte(password)) != nil {
		a.mu.Lock()
		a.fails = append(a.fails, a.now())
		a.mu.Unlock()
		return false
	}
	b := make([]byte, 32)
	rand.Read(b)
	tok := hex.EncodeToString(b)
	a.mu.Lock()
	for k, exp := range a.sessions { // 期限切れを片付ける
		if a.now().After(exp) {
			delete(a.sessions, k)
		}
	}
	a.sessions[tok] = a.now().Add(sessionTTL)
	a.fails = a.fails[:0]
	a.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: tok, Path: "/", HttpOnly: true,
		SameSite: http.SameSiteStrictMode, MaxAge: int(sessionTTL.Seconds()),
		Secure: r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")})
	return true
}

func (a *adminAuth) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		a.mu.Lock()
		delete(a.sessions, c.Value)
		a.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteStrictMode})
}

// wrap は /health とログイン画面のほかを、ログイン（またはパスワード未設定なら同じ機械から）に限る。
func (a *adminAuth) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/health":
			next.ServeHTTP(w, r)
			return
		case !a.enabled():
			if isLoopback(r) {
				next.ServeHTTP(w, r)
				return
			}
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusForbidden)
			w.Write([]byte("管理画面のパスワード（admin_password_hash）が設定されていないため、同じ機械（127.0.0.1）からしか開けません。\n" +
				"mamori -hash-password でパスワードの bcrypt を作り、設定ファイルに書いてください。\n"))
			return
		case r.URL.Path == "/login":
			a.loginPage(w, r)
			return
		case r.URL.Path == "/logout" && r.Method == http.MethodPost:
			if !sameOrigin(r) {
				http.Error(w, "ほかのサイトからは操作できません", http.StatusForbidden)
				return
			}
			a.logout(w, r)
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		case a.valid(r):
			next.ServeHTTP(w, r)
			return
		case r.Method == http.MethodGet && (r.URL.Path == "/" || r.URL.Path == ""):
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		w.Write([]byte(`{"ok":false,"error":"ログインしてください（時間がたつと切れます）"}` + "\n"))
	})
}

// sameOrigin はブラウザが「別のサイトから」と言っていないか（言っていなければ許す）。
func sameOrigin(r *http.Request) bool {
	s := r.Header.Get("Sec-Fetch-Site")
	return s == "" || s == "same-origin" || s == "none"
}

func (a *adminAuth) loginPage(w http.ResponseWriter, r *http.Request) {
	msg := ""
	code := http.StatusOK
	if r.Method == http.MethodPost {
		switch wait := a.locked(); {
		case !sameOrigin(r):
			msg, code = "ほかのサイトからはログインできません。", http.StatusForbidden
		case wait > 0:
			msg, code = "まちがいが続いたので、"+strings.TrimSuffix(wait.Round(time.Minute).String(), "0s")+"ほど待ってからやり直してください。", http.StatusTooManyRequests
		default:
			r.Body = http.MaxBytesReader(w, r.Body, 4096)
			if a.login(w, r, r.PostFormValue("password")) {
				ip, _, _ := net.SplitHostPort(r.RemoteAddr)
				log.Printf("管理画面にログイン（%s から）", ip)
				http.Redirect(w, r, "/", http.StatusSeeOther)
				return
			}
			ip, _, _ := net.SplitHostPort(r.RemoteAddr)
			log.Printf("管理画面のログインに失敗（%s から）", ip)
			msg, code = "パスワードが違います。", http.StatusUnauthorized
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'")
	w.WriteHeader(code)
	loginTmpl.Execute(w, msg)
}

var loginTmpl = template.Must(template.New("l").Parse(`<!doctype html><html lang="ja"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>mamori ログイン</title>
<style>body{font-family:sans-serif;max-width:22em;margin:4em auto;padding:0 1em;color:#222}
h1{font-size:1.3em}input{font:inherit;width:100%;box-sizing:border-box;padding:.6em;margin:.4em 0 1em;border:1px solid #bbb;border-radius:4px}
button{font:inherit;width:100%;padding:.6em;background:#1565c0;color:#fff;border:0;border-radius:4px;cursor:pointer}
.err{color:#b00020}</style>
<h1>mamori 管理画面</h1>
{{if .}}<p class="err">{{.}}</p>{{end}}
<form method="post" action="/login"><label>パスワード<input type="password" name="password" autocomplete="current-password" autofocus required></label>
<button type="submit">ログイン</button></form>`))

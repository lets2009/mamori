package proxy

import (
	"compress/gzip"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"mamori/internal/config"
	"mamori/internal/detect"
	"mamori/internal/rules"
)

// 後ろのサーバー役：/ に 30 本のリンク、/p/N はページ、/echo は届いたヘッダーを返す。
func backend(t *testing.T) *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Server", "Apache/2.4.1")
		w.Header().Set("X-Powered-By", "PHP/8.1")
		var b strings.Builder
		b.WriteString("<html><body>")
		for i := range 30 {
			fmt.Fprintf(&b, `<a href="/p/%d">p%d</a>`, i, i)
		}
		b.WriteString("</body></html>")
		if strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
			w.Header().Set("Content-Encoding", "gzip")
			zw := gzip.NewWriter(w)
			zw.Write([]byte(b.String()))
			zw.Close()
			return
		}
		w.Write([]byte(b.String()))
	})
	mux.HandleFunc("/p/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(`<html><a href="/">top</a></html>`))
	})
	mux.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "xff=%s|real=%s|orig=%s|host=%s|key=%s", r.Header.Get("X-Forwarded-For"),
			r.Header.Get("X-Real-Ip"), r.Header.Get("X-Original-Url"), r.Host, r.Header.Get("X-Mamori-Key"))
	})
	mux.HandleFunc("/upload", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		fmt.Fprintf(w, "len=%d tail=%s", len(b), b[len(b)-8:])
	})
	s := httptest.NewServer(mux)
	t.Cleanup(s.Close)
	return s
}

func front(t *testing.T, mode string) (*httptest.Server, *Server) {
	be := backend(t)
	cfg := config.Default()
	cfg.Mode = mode
	cfg.AllowCIDRs = nil
	cfg.Sites = []config.Site{{Hosts: []string{"example.com"}, Backend: be.URL}}
	cfg.LogPath = ""
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	sw := detect.NewSwitches()
	eng := detect.New(detect.Options{BlockScore: cfg.BlockScore, BanAfterBlocks: 3, BanDuration: time.Minute,
		MinChromeMajor: 110, MinFirefoxMajor: 100, Switches: sw})
	lg, _ := OpenLogger("")
	set, err := rules.New(cfg.Rules, cfg.Vaccines, "")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(cfg, eng, set, sw, detect.NewTLSRegistry(), lg)
	if err != nil {
		t.Fatal(err)
	}
	fs := httptest.NewServer(srv)
	t.Cleanup(fs.Close)
	return fs, srv
}

const ffUA = "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0"

func get(t *testing.T, fs *httptest.Server, host, path, ua string, hdr map[string]string) (*http.Response, string) {
	req, _ := http.NewRequest("GET", fs.URL+path, nil)
	req.Host = host
	if ua != "" {
		req.Header.Set("User-Agent", ua)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := fs.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var rd io.Reader = resp.Body
	if resp.Header.Get("Content-Encoding") == "gzip" {
		zr, err := gzip.NewReader(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		rd = zr
	}
	b, _ := io.ReadAll(rd)
	resp.Body.Close()
	return resp, string(b)
}

var browserHdr = map[string]string{
	"Accept": "text/html,*/*;q=0.8", "Accept-Language": "ja", "Accept-Encoding": "gzip, br",
}

func TestUnknownHostRejected(t *testing.T) {
	fs, _ := front(t, "enforce")
	resp, _ := get(t, fs, "evil.example", "/", ffUA, browserHdr)
	if resp.StatusCode != http.StatusMisdirectedRequest {
		t.Fatalf("知らない Host は 421: %d", resp.StatusCode)
	}
}

func TestSpoofedForwardHeadersRemoved(t *testing.T) {
	fs, _ := front(t, "enforce")
	h := map[string]string{"X-Forwarded-For": "1.2.3.4", "X-Real-IP": "1.2.3.4", "X-Original-URL": "/admin"}
	_, body := get(t, fs, "example.com", "/echo", ffUA, h)
	if strings.Contains(body, "1.2.3.4") || strings.Contains(body, "/admin") {
		t.Fatalf("偽の転送ヘッダーが残っている: %s", body)
	}
	if !strings.Contains(body, "real=127.0.0.1") || !strings.Contains(body, "host=example.com") {
		t.Fatalf("本当の接続元と Host が渡っていない: %s", body)
	}
}

func TestBrowsingThroughGzipLinksPassesAndHeadersCleaned(t *testing.T) {
	fs, srv := front(t, "enforce")
	resp, body := get(t, fs, "example.com", "/", ffUA, browserHdr)
	if resp.StatusCode != 200 || !strings.Contains(body, "/p/29") {
		t.Fatalf("トップが取れない: %d", resp.StatusCode)
	}
	if resp.Header.Get("Server") != "" || resp.Header.Get("X-Powered-By") != "" {
		t.Fatal("Server / X-Powered-By を消していない")
	}
	if resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("セキュリティ用ヘッダーが付いていない")
	}
	for i := range 18 {
		resp, _ := get(t, fs, "example.com", fmt.Sprintf("/p/%d", i), ffUA, browserHdr)
		if resp.StatusCode != 200 {
			t.Fatalf("/p/%d が %d（gzip の中のリンクを覚えていない？）", i, resp.StatusCode)
		}
	}
	if s := srv.Stats().Snapshot(); s.Blocked != 0 || s.WouldBlk != 0 {
		t.Fatalf("止めていないはず: %+v", s)
	}
}

func TestScannerGets403InEnforce(t *testing.T) {
	fs, _ := front(t, "enforce")
	var last *http.Response
	var body string
	for _, p := range []string{"/.env", "/.git/config", "/wp-login.php"} {
		last, body = get(t, fs, "example.com", p, "Go-http-client/1.1", nil)
	}
	if last.StatusCode != 403 || !strings.Contains(body, "アクセスできません") {
		t.Fatalf("スキャナーは 403: %d", last.StatusCode)
	}
}

func TestObserveModeOnlyRecords(t *testing.T) {
	fs, srv := front(t, "observe")
	for _, p := range []string{"/.env", "/.git/config", "/wp-login.php"} {
		resp, _ := get(t, fs, "example.com", p, "Go-http-client/1.1", nil)
		if resp.StatusCode == 403 {
			t.Fatal("見るだけモードでは止めない")
		}
	}
	if srv.Stats().Snapshot().WouldBlk == 0 {
		t.Fatal("「止めるはず」を数えていない")
	}
}

func post(t *testing.T, fs *httptest.Server, path, ctype, body string) (*http.Response, string) {
	req, _ := http.NewRequest("POST", fs.URL+path, strings.NewReader(body))
	req.Host = "example.com"
	req.Header.Set("User-Agent", ffUA)
	req.Header.Set("Accept", "text/html")
	req.Header.Set("Accept-Language", "ja")
	req.Header.Set("Content-Type", ctype)
	resp, err := fs.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(b)
}

func TestVaccineBlocksPHP2ShellButUploadsPassIntact(t *testing.T) {
	fs, srv := front(t, "enforce")
	const ct = "multipart/form-data; boundary=XyZ"
	// 1MB のファイル送信（本文の先頭 256KB を読んだあとも、全部が後ろへ届く）
	big := "--XyZ\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.bin\"\r\n\r\n" +
		strings.Repeat("A", 1<<20) + "\r\n--XyZ--END"
	resp, body := post(t, fs, "/upload", ct, big)
	if resp.StatusCode != 200 || body != fmt.Sprintf("len=%d tail=XyZ--END", len(big)) {
		t.Fatalf("本文が欠けた: %d %s", resp.StatusCode, body)
	}

	// 同じ相手が php2shell の形を送ると止める（点数が積まれるので以後も止まる）
	resp, _ = post(t, fs, "/upload", ct, "--XyZ\r\nContent-Disposition: form-data; name=\"PHP_SESSION_UPLOAD_PROGRESS\"\r\n\r\nx\r\n--XyZ--")
	if resp.StatusCode != 403 {
		t.Fatalf("php2shell の形は 403: %d", resp.StatusCode)
	}
	rec := srv.Stats().Snapshot().Recent[0]
	if rec.Signals[len(rec.Signals)-1].Name != "vaccine:php2shell-2026" {
		t.Fatalf("理由にワクチンが記録されていない: %+v", rec.Signals)
	}
}

// 前に nginx がいる構成：信じてよい入口から来た X-Real-IP だけを本当の接続元として使う。
func TestTrustedProxyRealIP(t *testing.T) {
	fs, srv := front(t, "enforce")
	h := map[string]string{"X-Real-IP": "203.0.113.9", "X-Forwarded-Proto": "https"}
	_, body := get(t, fs, "example.com", "/echo", ffUA, h)
	if !strings.Contains(body, "real=127.0.0.1") {
		t.Fatalf("信じていない相手の X-Real-IP を使った: %s", body)
	}
	_, n, _ := net.ParseCIDR("127.0.0.0/8")
	srv.trusted = []*net.IPNet{n}
	_, body = get(t, fs, "example.com", "/echo", ffUA, h)
	if !strings.Contains(body, "real=203.0.113.9") || !strings.Contains(body, "xff=203.0.113.9|") {
		t.Fatalf("入口が付けた本当の接続元が後ろへ渡っていない: %s", body)
	}
	// 締め出しも本当の接続元で数える（入口の IP で全員を締め出さない）
	for _, p := range []string{"/.env", "/.git/config", "/wp-config.php", "/.aws/credentials"} {
		get(t, fs, "example.com", p, "Go-http-client/1.1", map[string]string{"X-Real-IP": "198.51.100.66"})
	}
	if resp, _ := get(t, fs, "example.com", "/echo", ffUA, h); resp.StatusCode != 200 {
		t.Fatalf("別の人まで締め出された: %d", resp.StatusCode)
	}
	if _, ok := srv.engine.Stats().Bans["198.51.100.66"]; !ok {
		t.Fatalf("探りに来た本人が締め出されていない: %v", srv.engine.Stats().Bans)
	}
}

// 自社の道具の合言葉（X-Mamori-Key）は決まりで通し、後ろへは渡さない。
func TestMamoriKeyAllowsAndIsStripped(t *testing.T) {
	fs, srv := front(t, "enforce")
	var user []*rules.Rule
	user = append(user, &rules.Rule{ID: "own-tools", Name: "自社の道具", Action: rules.Allow,
		Cond: rules.Cond{Headers: map[string]string{"X-Mamori-Key": "^s3cret-key$"}}})
	set, err := rules.New(user, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	srv.rules = set
	// ブラウザでない道具が何度来ても止めない
	for i := 0; i < 10; i++ {
		resp, body := get(t, fs, "example.com", "/echo", "mitech-autoposter/1.0", map[string]string{"X-Mamori-Key": "s3cret-key"})
		if resp.StatusCode != 200 || !strings.HasSuffix(body, "|key=") {
			t.Fatalf("%d 回目: %d %s", i, resp.StatusCode, body)
		}
	}
	// 合言葉が違えば通常どおり数える
	if _, body := get(t, fs, "example.com", "/echo", "mitech-autoposter/1.0", map[string]string{"X-Mamori-Key": "wrong"}); !strings.HasSuffix(body, "|key=") {
		t.Fatalf("違う合言葉も後ろへ渡さない: %s", body)
	}
}

func TestBackendTransportKeepsConnectionsAndHasTimeouts(t *testing.T) {
	tr := backendTransport()
	if tr.MaxIdleConnsPerHost < 100 || tr.ResponseHeaderTimeout == 0 || tr.Proxy != nil {
		t.Fatalf("後ろへの接続の設定: %+v", tr)
	}
}

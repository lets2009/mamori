// Package proxy は前に立つ逆プロキシ本体。検査して、通すものだけ後ろの nginx / Apache に渡す。
package proxy

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"mamori/internal/config"
	"mamori/internal/detect"
	"mamori/internal/netvac"
	"mamori/internal/pathnorm"
	"mamori/internal/rules"
)

const maxHTMLScan = 2 << 20 // リンクを読む HTML の上限（2MB）

type Server struct {
	cfg     *config.Config
	engine  *detect.Engine
	rules   *rules.Set
	tlsReg  *detect.TLSRegistry
	sites   map[string]*httputil.ReverseProxy
	trusted []*net.IPNet
	log     *Logger
	stats   *Stats
	sw      *detect.Switches
	net     *netvac.Manager // nil なら通信の層のワクチンは使わない
	chal    *challenger     // nil なら確認画面は使わない
	enforce atomic.Bool

	stateMu   sync.Mutex
	statePath string
	token     string // 管理画面の書き換え用（画面に埋め込む）
}

// Mode は今の動作（observe / enforce）。
func (s *Server) Mode() string {
	if s.enforce.Load() {
		return "enforce"
	}
	return "observe"
}

type ctxKey struct{}

type reqCtx struct {
	ip     string // 本当の接続元
	client *detect.Client
	host   string
	path   string
	total  int
	tls    bool
}

func New(cfg *config.Config, eng *detect.Engine, set *rules.Set, sw *detect.Switches, reg *detect.TLSRegistry, lg *Logger) (*Server, error) {
	s := &Server{cfg: cfg, engine: eng, rules: set, sw: sw, tlsReg: reg, sites: map[string]*httputil.ReverseProxy{},
		log: lg, stats: NewStats(), token: newID() + newID()}
	s.enforce.Store(cfg.Mode == "enforce")
	for _, c := range cfg.TrustedProxies {
		_, n, _ := net.ParseCIDR(c)
		s.trusted = append(s.trusted, n)
	}
	for _, site := range cfg.Sites {
		target, err := url.Parse(site.Backend)
		if err != nil {
			return nil, err
		}
		rp := &httputil.ReverseProxy{
			Rewrite:        func(pr *httputil.ProxyRequest) { s.rewrite(pr, target) },
			Transport:      backendTransport(),
			ModifyResponse: s.modifyResponse,
			ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
				log.Printf("転送先エラー %s %s: %v", r.Host, r.URL.Path, err)
				w.WriteHeader(http.StatusBadGateway)
			},
		}
		for _, h := range site.Hosts {
			s.sites[strings.ToLower(h)] = rp
		}
	}
	return s, nil
}

// backendTransport は後ろのサーバーへの接続の設定。既定（http.DefaultTransport）は待たせておける接続が
// 1 つの宛先に 2 本だけなので、同時に来ると毎回つなぎ直しになる。応答が始まるまでの待ち時間にも上限を付ける
// （後ろが固まったとき、接続をためこまないように。応答の本文が長く続くのは止めない）。
func backendTransport() *http.Transport {
	return &http.Transport{
		Proxy:                 nil, // 後ろのサーバーへは、環境変数のプロキシを通さず直接つなぐ
		DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          512,
		MaxIdleConnsPerHost:   128,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 120 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
}

func (s *Server) Stats() *Stats { return s.stats }

// EnableChallenge は確認画面を使えるようにする（keyPath は通行証の署名の鍵の保存先。空なら再起動で作り直す）。
func (s *Server) EnableChallenge(keyPath string, bits int) error {
	c, err := newChallenger(keyPath, bits)
	if err != nil {
		return err
	}
	s.chal = c
	return nil
}

// SetNet は通信の層のワクチンをつなぐ。
func (s *Server) SetNet(m *netvac.Manager) { s.net = m }

// 外から届いたら捨てるヘッダー。後ろのアプリが「信頼できる転送元が付けた」と誤解しやすいもの。
var spoofableHeaders = []string{
	"Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Forwarded-Port",
	"X-Forwarded-Server", "X-Forwarded-Prefix", "X-Real-Ip", "X-Client-Ip", "Client-Ip", "True-Client-Ip",
	"X-Cluster-Client-Ip", "X-Original-Url", "X-Rewrite-Url", "X-Original-Host", "X-Host", "X-Http-Method-Override",
	"X-Http-Method", "X-Method-Override", "Cf-Connecting-Ip", "Fastly-Client-Ip",
	"X-Mamori-Key", // 自社の道具が mamori を通るための合言葉。後ろへは渡さない
}

func (s *Server) rewrite(pr *httputil.ProxyRequest, target *url.URL) {
	for _, h := range spoofableHeaders {
		pr.Out.Header.Del(h)
	}
	pr.SetURL(target)
	pr.Out.Host = pr.In.Host // 後ろのバーチャルホストはそのまま
	ip, _, _ := net.SplitHostPort(pr.In.RemoteAddr)
	proto := "http"
	if pr.In.TLS != nil {
		proto = "https"
	}
	if rc, ok := pr.In.Context().Value(ctxKey{}).(*reqCtx); ok {
		ip = rc.ip
		if rc.tls {
			proto = "https"
		}
	}
	pr.Out.Header.Set("X-Forwarded-For", ip)
	pr.Out.Header.Set("X-Forwarded-Host", pr.In.Host)
	pr.Out.Header.Set("X-Forwarded-Proto", proto)
	pr.Out.Header.Set("X-Real-IP", ip)
	// リンクを読むため、圧縮は gzip だけにしてもらう（br などは読めない）
	if ae := pr.In.Header.Get("Accept-Encoding"); strings.Contains(strings.ToLower(ae), "gzip") {
		pr.Out.Header.Set("Accept-Encoding", "gzip")
	} else {
		pr.Out.Header.Del("Accept-Encoding")
	}
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	host := detect.StripPort(r.Host)
	rp := s.sites[host]
	ip, secure := s.clientOf(r)
	if rp == nil {
		s.stats.Add("unknown_host", false, false)
		s.log.Write(Entry{Time: start, IP: ip, Host: r.Host, Method: r.Method, Path: r.URL.Path,
			UA: r.UserAgent(), Action: "reject_host", Status: http.StatusMisdirectedRequest})
		if s.sw.RejectHost.Load() {
			w.Header().Set("Connection", "close")
			http.Error(w, "unknown host", http.StatusMisdirectedRequest)
			return
		}
		for _, p := range s.sites { // 拒否しない設定なら最初のサイトへ
			rp = p
			break
		}
	}

	// 確認画面の答え（/.mamori/verify）
	if s.chal != nil && r.URL.Path == verifyPath && r.Method == http.MethodPost {
		ok := s.chal.Verify(w, r, ip, secure)
		act := "verify_ok"
		if !ok {
			act = "verify_ng"
			s.chal.Page(w, r, ip) // 違っていたら（期限切れなど）もう一度
		}
		s.stats.Add(act, false, false)
		s.log.Write(Entry{Time: start, IP: ip, Host: host, Method: r.Method, Path: r.URL.Path, UA: r.UserAgent(), Action: act})
		return
	}
	passed := s.chal != nil && s.chal.Passed(r, ip)

	var tinfo *detect.TLSInfo
	if r.TLS != nil {
		tinfo = s.tlsReg.Get(r.RemoteAddr)
	}
	if s.cfg.MaxBodyMB > 0 && r.Body != nil {
		r.Body = http.MaxBytesReader(w, r.Body, int64(s.cfg.MaxBodyMB)<<20)
	}

	// 決まり・ワクチン（本文に条件があるものは、本文の先頭だけ読んで戻す）
	var body []byte
	if s.rules.NeedsBody(r) {
		orig := r.Body
		body, _ = io.ReadAll(io.LimitReader(orig, int64(s.cfg.BodyScanKB)<<10))
		r.Body = readCloser{io.MultiReader(bytes.NewReader(body), orig), orig}
	}
	cleanPath := pathnorm.Clean(r.URL.Path) // 判定用（後ろへ送るパスは変えない）
	rr := s.rules.Check(&rules.Req{R: r, IP: net.ParseIP(ip), Host: host, Body: body})
	var extra []detect.Signal
	for _, h := range rr.Hits {
		extra = append(extra, detect.Signal{Name: h.SignalName(), Score: h.Score, Kind: detect.Behavior})
	}

	var d detect.Decision
	var client *detect.Client
	if rr.Allow {
		d = detect.Decision{Allowlisted: true, Signals: extra}
	} else {
		d, client = s.engine.Evaluate(detect.Input{R: r, IP: ip, Host: host, TLS: tinfo, Secure: secure, Extra: extra,
			ForceBlock: rr.Block, Verified: passed})
		if rr.Block && !d.Block { // 許可した IP からでも、ワクチン・決まりの「止める」は効かせる
			d.Block = true
			d.Signals = append(d.Signals, extra...)
		}
	}

	// robots.txt・サイトマップなどは、はっきりした攻撃でなければ止めない（ロボットがサイトの決まりを読めるように）。
	// 画像・CSS・JS・フォントも同じ：確認画面は画像では動かず、ブラウザが裏で取る画像（サイトのアイコンなど）は
	// ヘッダーが少なく点数が付きやすい（12/09 本番で Edge の人のアイコンを止めていた）。部品を取るだけでは害は無い。
	if d.Block && !d.Strong && !rr.Block && !d.Banned && (detect.IsCrawlControlPath(cleanPath) || detect.IsAssetPath(cleanPath)) {
		d.Block, d.NewBan = false, false
	}
	action := "allow"
	enforce := s.enforce.Load()
	// 確認画面で済ませてよいか：ページの表示（GET）で、はっきりした攻撃でも IP ごとの締め出しでもなく、
	// 決まり・ワクチンの「止める」でもないとき
	canChal := s.chal != nil && s.sw.Challenge.Load() && (r.Method == http.MethodGet || r.Method == http.MethodHead) &&
		detect.IsNavigation(r) && !d.Strong && !rr.Block
	switch {
	case canChal && !passed && (d.Block || rr.Challenge) && enforce:
		action = "challenge"
	case canChal && !passed && (d.Block || rr.Challenge):
		action = "would_challenge"
	case d.Block && enforce && d.Banned:
		action = "banned"
	case d.Block && enforce:
		action = "block"
	case d.Block:
		action = "would_block"
	}
	if d.NewBan {
		log.Printf("締め出し: %s（%d 分）", ip, s.cfg.BanMinutes)
	}

	entry := Entry{Time: start, IP: ip, Host: host, Method: r.Method, Path: r.URL.Path, Query: r.URL.RawQuery,
		UA: r.UserAgent(), Score: d.Total, Static: d.Static, Behavior: d.Behavior, Signals: d.Signals,
		Action: action, NewBan: d.NewBan, BanScope: d.BanScope, Proto: r.Proto}
	if action == "challenge" {
		entry.Status = http.StatusForbidden
		s.stats.Add(action, false, d.NewBan)
		s.stats.AddSignals(d.Signals)
		s.stats.Recent(entry)
		s.log.Write(entry)
		s.chal.Page(w, r, ip)
		return
	}
	if action == "block" || action == "banned" {
		entry.ID = newID()
		entry.Status = http.StatusForbidden
		s.stats.Add(action, true, d.NewBan)
		s.stats.AddSignals(d.Signals)
		s.stats.Recent(entry)
		s.log.Write(entry)
		blockPage(w, entry.ID)
		return
	}

	rc := &reqCtx{ip: ip, client: client, host: host, path: cleanPath, total: d.Total, tls: secure}
	rec := &statusRecorder{ResponseWriter: w, status: 200}
	rp.ServeHTTP(rec, r.WithContext(context.WithValue(r.Context(), ctxKey{}, rc)))

	entry.Status = rec.status
	s.stats.Add(action, false, d.NewBan)
	if d.Total > 0 || action != "allow" || len(d.Signals) > 0 {
		s.stats.AddSignals(d.Signals)
		s.stats.Recent(entry)
		s.log.Write(entry)
	}
}

// clientOf は本当の接続元と HTTPS かどうかを返す。信じてよい入口（trusted_proxies）から来たときだけ、
// その入口が付けた X-Real-IP・X-Forwarded-Proto を使う（ほかから来た同じヘッダーは偽物として無視する）。
func (s *Server) clientOf(r *http.Request) (string, bool) {
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	secure := r.TLS != nil
	if p := net.ParseIP(ip); p != nil {
		for _, n := range s.trusted {
			if !n.Contains(p) {
				continue
			}
			if real := net.ParseIP(strings.TrimSpace(r.Header.Get("X-Real-IP"))); real != nil {
				ip = real.String()
			}
			secure = secure || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
			break
		}
	}
	return ip, secure
}

func (s *Server) modifyResponse(resp *http.Response) error {
	h := resp.Header
	h.Del("X-Powered-By")
	h.Del("Server")
	rc, _ := resp.Request.Context().Value(ctxKey{}).(*reqCtx)
	if s.sw.SecurityHeaders.Load() {
		setIfMissing(h, "X-Content-Type-Options", "nosniff")
		setIfMissing(h, "Referrer-Policy", "strict-origin-when-cross-origin")
		if rc != nil && rc.tls {
			setIfMissing(h, "Strict-Transport-Security", "max-age=31536000")
		}
	}
	if rc == nil || rc.client == nil {
		return nil
	}
	isHTML := resp.StatusCode == 200 && strings.HasPrefix(strings.ToLower(h.Get("Content-Type")), "text/html")
	var links []string
	if isHTML {
		links = s.extractLinks(resp, rc)
	}
	s.engine.Observe(rc.client, rc.host, rc.path, resp.StatusCode, isHTML, links, rc.total)
	return nil
}

type readCloser struct {
	io.Reader
	io.Closer
}

// extractLinks は応答の HTML を読み（中身は変えずにそのまま返す）、載っているリンクを取り出す。
func (s *Server) extractLinks(resp *http.Response, rc *reqCtx) []string {
	ce := strings.ToLower(resp.Header.Get("Content-Encoding"))
	if ce != "" && ce != "gzip" && ce != "identity" {
		return nil
	}
	orig := resp.Body
	buf, err := io.ReadAll(io.LimitReader(orig, maxHTMLScan+1))
	resp.Body = readCloser{io.MultiReader(bytes.NewReader(buf), orig), orig}
	if err != nil || len(buf) > maxHTMLScan {
		return nil
	}
	data := buf
	if ce == "gzip" {
		zr, err := gzip.NewReader(bytes.NewReader(buf))
		if err != nil {
			return nil
		}
		data, _ = io.ReadAll(io.LimitReader(zr, 4*maxHTMLScan))
	}
	scheme := "http"
	if rc.tls {
		scheme = "https"
	}
	base := &url.URL{Scheme: scheme, Host: rc.host, Path: rc.path}
	if bytes.Contains(data, []byte("/wp-content/")) || bytes.Contains(data, []byte("/wp-includes/")) {
		s.engine.MarkWordPress(rc.host)
	}
	return detect.ExtractLinks(data, base)
}

func setIfMissing(h http.Header, k, v string) {
	if h.Get(k) == "" {
		h.Set(k, v)
	}
}

type statusRecorder struct {
	http.ResponseWriter
	status int
	wrote  bool
}

func (r *statusRecorder) WriteHeader(code int) {
	if !r.wrote {
		r.status = code
		r.wrote = true
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Write(b []byte) (int, error) {
	r.wrote = true
	return r.ResponseWriter.Write(b)
}

func (r *statusRecorder) Flush() {
	if f, ok := r.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (r *statusRecorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

func newID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func blockPage(w http.ResponseWriter, id string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusForbidden)
	fmt.Fprintf(w, `<!doctype html><html lang="ja"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>アクセスできません</title><body style="font-family:sans-serif;max-width:36em;margin:3em auto;padding:0 1em;line-height:1.7">
<h1 style="font-size:1.3em">アクセスできません</h1>
<p>安全のため、このアクセスを止めました。普通にご覧になっていてこの画面が出た場合は、お手数ですがサイトの管理者に次の番号をお知らせください。</p>
<p style="font-size:1.2em"><code>%s</code></p>
<p style="color:#666;font-size:.9em">Access was blocked for security reasons. Reference: %s</p></body></html>`, id, id)
}

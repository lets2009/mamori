package detect

import (
	"net"
	"net/http"
	"net/url"
	"strings"
)

// Kind は点数のたまり方の区別。
//   - Static: リクエストの見た目（毎回同じになるもの）。積み上げず、その回だけ数える。
//   - Behavior: 振る舞い（探りに来た・迷子のように回る等）。相手ごとに積み上げ、時間で減る。
type Kind int

const (
	Static Kind = iota
	Behavior
)

type Signal struct {
	Name  string `json:"name"`
	Score int    `json:"score"`
	Kind  Kind   `json:"-"`
}

// SignalNames は管理画面・ログ用の日本語の説明。
var SignalNames = map[string]string{
	"no_ua":                      "User-Agent が無い",
	"attack_tool":                "攻撃ツールを名乗っている",
	"http_library":               "ブラウザでない HTTP ライブラリ",
	"browser_no_accept":          "ブラウザを名乗るのに Accept が無い",
	"browser_no_accept_language": "ブラウザを名乗るのに Accept-Language が無い",
	"browser_no_accept_encoding": "ブラウザを名乗るのに Accept-Encoding が無い",
	"chromium_no_client_hints":   "Chrome を名乗るのに sec-ch-ua が無い",
	"browser_no_sec_fetch":       "新しいブラウザを名乗るのに Sec-Fetch-* が無い",
	"tls_no_grease":              "Chrome/Safari を名乗るのに TLS の癖が違う（偽装）",
	"alpn_no_h2":                 "Chrome を名乗るのに HTTP/2 を使えないと言っている",
	"old_browser":                "とても古いブラウザの版",
	"host_is_ip":                 "Host が IP アドレス",
	"absolute_uri":               "プロキシ向けの書き方（絶対 URL）",
	"fake_good_bot":              "検索エンジンを名乗る偽物",
	"no_subresources":            "ページだけ取って画像や CSS を一切取らない",
	"bad_method":                 "TRACE など使われないメソッド",
	"odd_method":                 "普通でないメソッド",
	"probe_path":                 "設定ファイル・管理用の場所を探りに来た",
	"admin_probe":                "このサイトに無い管理画面を探りに来た",
	"injection":                  "パス・クエリに攻撃の書き方",
	"wander":                     "見せていない URL ばかりに来る",
	"wander_many":                "見せていない URL ばかりに来る（多数）",
	"many_404":                   "存在しない URL を続けて叩く",
	"many_404_heavy":             "存在しない URL を続けて叩く（多数）",
	"referer_unseen":             "見ていないページから来たと名乗る",
	"too_fast":                   "人では無理な速さでページを移る",
	"post_cold":                  "ページを見ずにいきなり送信してくる",
	"login_cold":                 "ログイン画面を見ずにいきなりログインを送る",
	"login_cold_surge":           "ログイン画面を見ずにログイン（サイト全体で総当たりが急増中）",
	"login_rate":                 "ログインの送信が多すぎる（10 分あたり）",
}

// staticSignals はリクエストの見た目から「普通はありえない」を探す。
func staticSignals(r *http.Request, ua UA, t *TLSInfo, secure bool, minChrome, minFirefox int) []Signal {
	var s []Signal
	add := func(name string, score int) { s = append(s, Signal{name, score, Static}) }
	h := r.Header

	switch {
	case ua.Raw == "":
		add("no_ua", 5)
	case matchLower(ua.Raw, attackTools) != "":
		add("attack_tool", 20)
	case matchLower(ua.Raw, httpLibraries) != "":
		add("http_library", 4)
	}

	if ua.Browserish {
		if h.Get("Accept") == "" {
			add("browser_no_accept", 2)
		}
		if h.Get("Accept-Language") == "" {
			add("browser_no_accept_language", 3)
		}
		if h.Get("Accept-Encoding") == "" {
			add("browser_no_accept_encoding", 2)
		}
	}

	// Sec-Fetch-* と Client Hints は HTTPS のときだけ送られる。
	if secure {
		modern := (ua.Family == FamChromium && ua.Major >= 80) ||
			(ua.Family == FamFirefox && ua.Major >= 90) ||
			(ua.Family == FamSafari && ua.Major >= 17)
		if modern && h.Get("Sec-Fetch-Mode") == "" {
			add("browser_no_sec_fetch", 3)
		}
		if ua.Family == FamChromium && ua.Major >= 90 && h.Get("Sec-Ch-Ua") == "" {
			add("chromium_no_client_hints", 3)
		}
	}
	if t != nil {
		if (ua.Family == FamChromium || ua.Family == FamSafari) && !t.GREASE {
			add("tls_no_grease", 4)
		}
		if ua.Family == FamChromium && !t.OffersH2() {
			add("alpn_no_h2", 3)
		}
	}
	if (ua.Family == FamChromium && ua.Major > 0 && ua.Major < minChrome) ||
		(ua.Family == FamFirefox && ua.Major > 0 && ua.Major < minFirefox) {
		add("old_browser", 2)
	}

	if net.ParseIP(StripPort(r.Host)) != nil {
		add("host_is_ip", 4)
	}
	if strings.Contains(r.RequestURI, "://") && !strings.HasPrefix(r.RequestURI, "/") {
		add("absolute_uri", 5)
	}
	return s
}

// 正当な用途が無い場所（あれば事故）。
var hardProbes = []string{
	"/.env", "/.git", "/.svn", "/.hg", "/.aws", "/.ssh", "/.ds_store", "/.htpasswd", "/.htaccess",
	"/.vscode", "/.idea", "/.docker", "/.npmrc", "/.bash_history", "/wp-config.php", "/config.json",
	"/vendor/phpunit", "/phpinfo", "/info.php", "/cgi-bin/", "/boaform", "/hnap1", "/actuator",
	"/server-status", "/server-info", "/_ignition", "/solr/admin", "/manager/html", "/telescope",
	"/debug/default/view", "/owa/auth/x.js", "/remote/fgt_lang", "/geoserver", "/druid/index.html",
}

// どの階層にあっても正当な用途が無いもの（前に / が付く区切りの頭で比べる）
var deepProbes = []string{"/.env", "/.git/", "/.aws/", "/.ssh/", "/.svn/", "/.hg/"}

var hardProbeSuffixes = []string{".bak", ".old", ".orig", ".swp", ".sql", ".sql.gz", ".tar.gz", ".zip", ".7z", ".rar", "~"}

// サイトによっては正当（WordPress なら wp-login.php など）。普通にあるページでなければ探り。
var softProbes = []string{
	"/wp-login.php", "/xmlrpc.php", "/wp-admin", "/wp-content/plugins/", "/wp-includes/", "/administrator",
	"/admin", "/phpmyadmin", "/pma", "/myadmin", "/mysql", "/adminer", "/user/login", "/login.action",
	"/console", "/jenkins", "/api/jsonws", "/webui", "/ecp/",
}

func hasPrefixFold(p string, list []string) bool {
	lp := strings.ToLower(p)
	for _, x := range list {
		if strings.HasPrefix(lp, x) {
			return true
		}
	}
	return false
}

// hasSegmentPrefixFold は / の区切りで前方一致を見る（/admin は /admins に当たらない）。
func hasSegmentPrefixFold(p string, list []string) bool {
	lp := strings.ToLower(p)
	for _, x := range list {
		if lp == x || strings.HasPrefix(lp, strings.TrimSuffix(x, "/")+"/") {
			return true
		}
	}
	return false
}

// IsHardProbe は正当な用途の無い場所かどうか。
func IsHardProbe(p string) bool {
	if hasPrefixFold(p, hardProbes) {
		return true
	}
	lp := strings.ToLower(p)
	// 設定・鍵・リポジトリの置き場は、どの階層にあっても探り（/api/.env・/src/.git/config など）
	for _, x := range deepProbes {
		if strings.Contains(lp, x) {
			return true
		}
	}
	for _, x := range hardProbeSuffixes {
		if strings.HasSuffix(lp, x) {
			return true
		}
	}
	return false
}

var injectionPatterns = []string{
	"../", "..\\", "/etc/passwd", "/proc/self", "php://", "file://", "expect://", "<script", "javascript:",
	"union select", "union all select", "sleep(", "benchmark(", "${jndi:", "${::-", "base64_decode(",
	"/bin/sh", "/bin/bash", "cmd.exe", "allow_url_include", "auto_prepend_file", "%00", "\x00",
	"<?php", "eval(", "onerror=", "information_schema",
}

// hasInjection はパスとクエリに攻撃の書き方があるかを調べる（2 回まで URL デコードして見る）。
func hasInjection(r *http.Request) bool {
	raw := r.URL.RawPath
	if raw == "" {
		raw = r.URL.Path
	}
	cand := raw + "?" + r.URL.RawQuery
	for range 3 {
		l := strings.ToLower(cand)
		for _, p := range injectionPatterns {
			if strings.Contains(l, p) {
				return true
			}
		}
		d, err := url.QueryUnescape(cand)
		if err != nil || d == cand {
			break
		}
		cand = d
	}
	return false
}

var standardMethods = map[string]bool{
	"GET": true, "HEAD": true, "POST": true, "PUT": true, "PATCH": true, "DELETE": true, "OPTIONS": true,
}

var assetExt = map[string]bool{
	".js": true, ".mjs": true, ".css": true, ".map": true, ".png": true, ".jpg": true, ".jpeg": true, ".gif": true,
	".webp": true, ".avif": true, ".svg": true, ".ico": true, ".woff": true, ".woff2": true, ".ttf": true, ".otf": true,
	".eot": true, ".mp4": true, ".webm": true, ".mp3": true, ".json": false,
}

// IsAssetPath はページの部品（画像・CSS・JS・フォントなど）のパスか。
func IsAssetPath(p string) bool { return isAssetPath(p) }

// isAssetPath はページの部品（画像・CSS・JS・フォントなど）のパスか。
func isAssetPath(p string) bool {
	i := strings.LastIndexByte(p, '.')
	if i < 0 || strings.Contains(p[i:], "/") {
		return false
	}
	return assetExt[strings.ToLower(p[i:])]
}

// isWordPressPath は WordPress のサイトなら普通にあるパスか。
func isWordPressPath(p string) bool {
	return hasSegmentPrefixFold(p, []string{"/wp-admin", "/wp-includes", "/wp-content", "/wp-login.php", "/wp-json"})
}

// 「見せていない」とは数えない、誰でも直接来てよい場所。
var entryPaths = map[string]bool{
	"/": true, "/favicon.ico": true, "/robots.txt": true, "/ads.txt": true, "/app-ads.txt": true,
	"/apple-touch-icon.png": true, "/apple-touch-icon-precomposed.png": true, "/manifest.json": true,
	"/site.webmanifest": true, "/sw.js": true, "/service-worker.js": true, "/humans.txt": true,
}

// IsCrawlControlPath は検索・クロールの決まりを伝えるファイル（robots.txt・サイトマップ・ads.txt・/.well-known/）。
// ロボットが読めないと困るので、はっきりした攻撃でない限り止めない。
func IsCrawlControlPath(p string) bool {
	lp := strings.ToLower(p)
	return lp == "/robots.txt" || lp == "/ads.txt" || lp == "/app-ads.txt" || strings.HasPrefix(lp, "/.well-known/") ||
		(strings.HasPrefix(lp, "/sitemap") || strings.HasPrefix(lp, "/wp-sitemap")) && strings.HasSuffix(lp, ".xml")
}

// 検索（AI の検索を含む）のためのロボット。名乗るだけで本物か確かめられないので、
// 見た目・回遊の点数は数えないが、攻撃（探り・ワクチンなど）は今までどおり数える。
// 学習用（GPTBot・CCBot など）と SEO の調査（Ahrefs・Semrush など）は入れない＝ふつうに数える。
var searchCrawlers = []string{
	"oai-searchbot", "chatgpt-user", "perplexitybot", "perplexity-user", "claude-searchbot", "claude-user",
	"duckduckbot", "duckassistbot", "mistralai-user", "yahoo! slurp", "baiduspider", "yeti/", "naverbot",
}

// IsSearchCrawler は検索のためのロボットを名乗っているか。
func IsSearchCrawler(ua string) bool { return matchLower(ua, searchCrawlers) != "" }

func isEntryPath(p string) bool {
	return entryPaths[p] || strings.HasPrefix(p, "/.well-known/") || strings.HasPrefix(p, "/sitemap")
}

// IsNavigation はページの移動（人がリンクを踏んだ・URL を打った）らしいリクエストか。
func IsNavigation(r *http.Request) bool { return isNavigation(r) }

// isNavigation はページの移動（人がリンクを踏んだ・URL を打った）らしいリクエストか。
// ブラウザ以外は Sec-Fetch-Dest を送らないので移動扱いにする。
func isNavigation(r *http.Request) bool {
	if d := r.Header.Get("Sec-Fetch-Dest"); d != "" {
		return d == "document" || d == "iframe" || d == "frame"
	}
	a := r.Header.Get("Accept")
	return a == "" || strings.Contains(a, "text/html") || a == "*/*"
}

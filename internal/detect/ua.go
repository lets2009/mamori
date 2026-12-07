package detect

import (
	"regexp"
	"strconv"
	"strings"
)

// Family は User-Agent が名乗っているブラウザの系統。
type Family int

const (
	FamOther    Family = iota // ブラウザ以外、または厳しく見ない系統
	FamChromium               // Chrome / Edge / Opera（デスクトップ・Android）
	FamFirefox
	FamSafari // Safari と iOS 上のブラウザ（中身は WebKit）
)

// UA は User-Agent を読んだ結果。
type UA struct {
	Raw        string
	Family     Family
	Major      int  // 0 は不明
	Browserish bool // "Mozilla/5.0 (" で始まる＝ブラウザを名乗っている
}

var (
	reChrome    = regexp.MustCompile(`Chrome/(\d+)`)
	reFirefox   = regexp.MustCompile(`Firefox/(\d+)`)
	reSafariVer = regexp.MustCompile(`Version/(\d+)\S* (?:Mobile/\S+ )?Safari/`)
)

// ParseUA は User-Agent から系統と版を読む。誤判定を避けるため、
// 少数派のブラウザは FamOther として厳しい検査の対象から外す。
func ParseUA(s string) UA {
	u := UA{Raw: s, Browserish: strings.HasPrefix(s, "Mozilla/5.0 (")}
	if !u.Browserish {
		return u
	}
	switch {
	case containsAny(s, "CriOS/", "FxiOS/", "EdgiOS/"):
		u.Family = FamSafari
	case containsAny(s, "SamsungBrowser/", "YaBrowser/", "UCBrowser/", "HeadlessChrome/", "Electron/", "Chrome-Lighthouse"):
		// 厳しく見ない
	case reChrome.MatchString(s):
		u.Family = FamChromium
		u.Major = atoiSub(reChrome, s)
	case reFirefox.MatchString(s):
		u.Family = FamFirefox
		u.Major = atoiSub(reFirefox, s)
	case reSafariVer.MatchString(s):
		u.Family = FamSafari
		u.Major = atoiSub(reSafariVer, s)
	}
	return u
}

func atoiSub(re *regexp.Regexp, s string) int {
	m := re.FindStringSubmatch(s)
	if len(m) < 2 {
		return 0
	}
	n, _ := strconv.Atoi(m[1])
	return n
}

func containsAny(s string, subs ...string) bool {
	for _, x := range subs {
		if strings.Contains(s, x) {
			return true
		}
	}
	return false
}

// 攻撃用ツールそのもの。名乗った時点で止めてよい。
var attackTools = []string{
	"sqlmap", "nikto", "nuclei", "zgrab", "masscan", "nmap", "dirbuster", "gobuster",
	"ffuf", "feroxbuster", "wpscan", "acunetix", "netsparker", "openvas", "whatweb",
	"jaeles", "fuzz faster", "hydra", "commix",
}

// 汎用の HTTP ライブラリ。正当な用途（監視・連携）もあるので点数は控えめ。
var httpLibraries = []string{
	"curl/", "wget/", "python-requests", "python-urllib", "python-httpx", "aiohttp",
	"go-http-client", "java/", "okhttp", "libwww-perl", "node-fetch", "axios/", "undici",
	"scrapy", "phantomjs", "headlesschrome", "httpclient", "guzzlehttp", "ruby",
}

func matchLower(ua string, list []string) string {
	l := strings.ToLower(ua)
	for _, x := range list {
		if strings.Contains(l, x) {
			return x
		}
	}
	return ""
}

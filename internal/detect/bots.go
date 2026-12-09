package detect

import (
	"context"
	"net"
	"slices"
	"strings"
	"sync"
	"time"
)

// 検索エンジンのロボット。名乗っている名前と、逆引きで返るべきドメイン。
// 本物かどうかは「IP を逆引き → その名前を正引きして同じ IP に戻るか」で確かめる。
var goodBots = []struct {
	ua       string
	suffixes []string
}{
	// .googleusercontent.com は Google Cloud の利用者の VM にも付く名前なので、Googlebot の証明には使わない
	{"googlebot", []string{".googlebot.com", ".google.com"}},
	{"google-inspectiontool", []string{".googlebot.com", ".google.com"}},
	{"adsbot-google", []string{".googlebot.com", ".google.com"}},
	{"bingbot", []string{".search.msn.com"}},
	{"applebot", []string{".applebot.apple.com"}},
	{"yandexbot", []string{".yandex.ru", ".yandex.net", ".yandex.com"}},
}

// ClaimedGoodBot は User-Agent が検索エンジンを名乗っていれば、その逆引きドメインを返す。
func ClaimedGoodBot(ua string) []string {
	l := strings.ToLower(ua)
	for _, b := range goodBots {
		if strings.Contains(l, b.ua) {
			return b.suffixes
		}
	}
	return nil
}

// Resolver は DNS の問い合わせ（テストで差し替えられるようにしている）。
type Resolver interface {
	LookupAddr(ctx context.Context, addr string) ([]string, error)
	LookupHost(ctx context.Context, host string) ([]string, error)
}

type BotVerifier struct {
	res   Resolver
	mu    sync.Mutex
	cache map[string]botResult
}

type botResult struct {
	ok  bool
	exp time.Time
}

func NewBotVerifier(res Resolver) *BotVerifier {
	if res == nil {
		res = net.DefaultResolver
	}
	return &BotVerifier{res: res, cache: map[string]botResult{}}
}

// Verify は ip が suffixes のドメインに属する本物のロボットかを確かめる（結果は 1 日覚える）。
func (v *BotVerifier) Verify(ip string, suffixes []string, now time.Time) bool {
	key := ip + "|" + strings.Join(suffixes, ",")
	v.mu.Lock()
	if r, ok := v.cache[key]; ok && r.exp.After(now) {
		v.mu.Unlock()
		return r.ok
	}
	v.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	ok := false
	names, _ := v.res.LookupAddr(ctx, ip)
	for _, n := range names {
		n = strings.TrimSuffix(strings.ToLower(n), ".")
		if !slices.ContainsFunc(suffixes, func(s string) bool { return strings.HasSuffix(n, s) }) {
			continue
		}
		addrs, _ := v.res.LookupHost(ctx, n)
		if slices.Contains(addrs, ip) {
			ok = true
			break
		}
	}
	v.mu.Lock()
	if len(v.cache) > 50000 {
		clear(v.cache)
	}
	v.cache[key] = botResult{ok: ok, exp: now.Add(24 * time.Hour)}
	v.mu.Unlock()
	return ok
}

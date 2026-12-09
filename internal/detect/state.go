package detect

import (
	"hash/fnv"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	windowSize     = 20               // 振る舞いを見る直近のリクエスト数
	clientIdle     = 30 * time.Minute // これだけ来なければ忘れる
	maxLinked      = 5000             // 1 相手あたり覚えるリンク数
	behaviorHalf   = 10 * time.Minute // 振る舞いの点数が半分になるまでの時間
	blockMemory    = 10 * time.Minute
	knownMax       = 100000
	knownMinClient = 5 // これだけの別々の相手に正常に返したパスは「普通にあるページ」
)

type reqRec struct {
	at       time.Time
	path     string
	nav      bool // ページの移動（document）か
	unlinked bool // 見せていない・普通でもないパスか
	status   int  // 0 はまだ応答前
}

// Client は 1 つの相手（IP＋User-Agent）について覚えていること。
type Client struct {
	mu          sync.Mutex
	key         string
	keyHash     uint64
	ip          string
	lastSeen    time.Time
	linked      map[string]struct{} // host+path：この相手に見せたリンク
	requested   map[string]struct{} // host+path：この相手が取りに来たもの
	recent      []reqRec
	behavior    float64
	behaviorAt  time.Time
	blocks      []time.Time
	htmlPages   int
	subres      int
	loginPosts  []time.Time
	bannedUntil time.Time // この相手（IP＋User-Agent）だけの締め出し
	lastStrong  time.Time // 最後にはっきりした攻撃をしてきた時刻
	verified    bool      // 確認画面を通った（通った時に、それまでの回遊の点数を消した）
}

func (c *Client) addLinked(k string) {
	if len(c.linked) >= maxLinked {
		clear(c.linked)
	}
	c.linked[k] = struct{}{}
}

// Store は相手ごとの状態と IP の締め出しを持つ。
type Store struct {
	mu   sync.Mutex
	m    map[string]*Client
	bans map[string]time.Time
	ips  map[string]*ipRec
	max  int
}

// ipRec は IP ごとに数えるもの。相手は IP＋User-Agent で分けているので、User-Agent を変えるだけで
// 数え直しにならないよう、はっきりした攻撃で止めた回数とログインの送信だけは IP でも数える。
// （回遊などの弱い理由は IP では数えない。1 つの IP を大勢で使う回線の人を巻き込まないため）
type ipRec struct {
	strongBlocks []time.Time
	loginPosts   []time.Time
	lastSeen     time.Time
}

const loginWindow = 10 * time.Minute

func NewStore(max int) *Store {
	return &Store{m: map[string]*Client{}, bans: map[string]time.Time{}, ips: map[string]*ipRec{}, max: max}
}

func (s *Store) ipRecLocked(ip string, now time.Time) *ipRec {
	r, ok := s.ips[ip]
	if !ok {
		r = &ipRec{}
		if len(s.ips) < s.max {
			s.ips[ip] = r
		}
	}
	r.lastSeen = now
	return r
}

func within(ts []time.Time, now time.Time, d time.Duration) []time.Time {
	kept := ts[:0]
	for _, t := range ts {
		if now.Sub(t) < d {
			kept = append(kept, t)
		}
	}
	return kept
}

// AddStrongBlock は、この IP をはっきりした攻撃で止めた回数（直近 blockMemory の間）を 1 つ増やして返す。
func (s *Store) AddStrongBlock(ip string, now time.Time) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.ipRecLocked(ip, now)
	r.strongBlocks = append(within(r.strongBlocks, now, blockMemory), now)
	return len(r.strongBlocks)
}

// ResetStrongBlocks は締め出したあと、数え直しにする。
func (s *Store) ResetStrongBlocks(ip string) {
	s.mu.Lock()
	if r, ok := s.ips[ip]; ok {
		r.strongBlocks = r.strongBlocks[:0]
	}
	s.mu.Unlock()
}

// AddLogin は、この IP からのログインの送信（直近 10 分）を 1 つ増やして返す。
func (s *Store) AddLogin(ip string, now time.Time) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.ipRecLocked(ip, now)
	r.loginPosts = append(within(r.loginPosts, now, loginWindow), now)
	return len(r.loginPosts)
}

func (s *Store) Get(ip, ua string, now time.Time) *Client {
	key := ip + "\x00" + ua
	s.mu.Lock()
	defer s.mu.Unlock()
	if c, ok := s.m[key]; ok {
		return c
	}
	h := fnv.New64a()
	h.Write([]byte(key))
	c := &Client{key: key, keyHash: h.Sum64(), ip: ip, lastSeen: now,
		linked: map[string]struct{}{}, requested: map[string]struct{}{}}
	if len(s.m) < s.max {
		s.m[key] = c
	}
	return c
}

func (s *Store) Ban(ip string, until time.Time) {
	s.mu.Lock()
	s.bans[ip] = until
	s.mu.Unlock()
}

func (s *Store) BannedUntil(ip string, now time.Time) (time.Time, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.bans[ip]
	if !ok || !t.After(now) {
		return time.Time{}, false
	}
	return t, true
}

// Bans は締め出し中の IP と期限の一覧。
func (s *Store) Bans(now time.Time) map[string]time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]time.Time{}
	for ip, t := range s.bans {
		if t.After(now) {
			out[ip] = t
		}
	}
	return out
}

// ClientBans は相手（IP＋User-Agent）だけの締め出しの一覧（「IP ／ User-Agent の頭」→ 期限）。
func (s *Store) ClientBans(now time.Time) map[string]time.Time {
	s.mu.Lock()
	cs := make([]*Client, 0, len(s.m))
	for _, c := range s.m {
		cs = append(cs, c)
	}
	s.mu.Unlock()
	out := map[string]time.Time{}
	for _, c := range cs {
		c.mu.Lock()
		if c.bannedUntil.After(now) {
			ua := c.key[len(c.ip)+1:]
			if len(ua) > 60 {
				ua = ua[:60] + "…"
			}
			out[c.ip+" ／ "+ua] = c.bannedUntil
		}
		c.mu.Unlock()
	}
	return out
}

// Sweep はしばらく来ない相手と期限切れの締め出しを捨てる。
func (s *Store) Sweep(now time.Time) {
	s.mu.Lock()
	var cs []*Client
	for _, c := range s.m {
		cs = append(cs, c)
	}
	for ip, t := range s.bans {
		if !t.After(now) {
			delete(s.bans, ip)
		}
	}
	for ip, r := range s.ips {
		if now.Sub(r.lastSeen) > clientIdle {
			delete(s.ips, ip)
		}
	}
	s.mu.Unlock()
	for _, c := range cs {
		c.mu.Lock()
		idle := now.Sub(c.lastSeen) > clientIdle
		c.mu.Unlock()
		if idle {
			s.mu.Lock()
			delete(s.m, c.key)
			s.mu.Unlock()
		}
	}
}

func (s *Store) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.m)
}

// Known はサイト全体で「普通にある」と分かったパス（型にまとめたもの）。
// どこかのページからリンクされていたか、問題のない相手 knownMinClient 人以上に
// 正常に返したパスを「普通にある」とする。
type Known struct {
	mu sync.Mutex
	m  map[string]*knownStat
	wp map[string]bool // WordPress だと分かったサイト
}

type knownStat struct {
	linked  bool
	clients map[uint64]struct{}
}

func NewKnown() *Known { return &Known{m: map[string]*knownStat{}, wp: map[string]bool{}} }

func (k *Known) MarkWordPress(host string) {
	k.mu.Lock()
	k.wp[host] = true
	k.mu.Unlock()
}

func (k *Known) IsWordPress(host string) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.wp[host]
}

// knownFile は「普通にあるパス」を保存する形。再起動で忘れて誤検知が増えないように。
type knownFile struct {
	Version   int      `json:"version"`
	Paths     []string `json:"paths"`
	WordPress []string `json:"wordpress"`
}

func (k *Known) snapshot() knownFile {
	k.mu.Lock()
	defer k.mu.Unlock()
	f := knownFile{Version: 1}
	for key, st := range k.m {
		if st.linked || len(st.clients) >= knownMinClient {
			f.Paths = append(f.Paths, key)
		}
	}
	for h := range k.wp {
		f.WordPress = append(f.WordPress, h)
	}
	sort.Strings(f.Paths)
	return f
}

func (k *Known) restore(f knownFile) {
	k.mu.Lock()
	defer k.mu.Unlock()
	for _, key := range f.Paths {
		if len(k.m) >= knownMax {
			break
		}
		k.m[key] = &knownStat{linked: true}
	}
	for _, h := range f.WordPress {
		k.wp[h] = true
	}
}

func (k *Known) stat(key string) *knownStat {
	st := k.m[key]
	if st == nil {
		if len(k.m) >= knownMax {
			return nil
		}
		st = &knownStat{}
		k.m[key] = st
	}
	return st
}

func (k *Known) MarkLinked(host, path string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if st := k.stat(host + PathTemplate(path)); st != nil {
		st.linked = true
	}
}

func (k *Known) MarkServed(host, path string, client uint64) {
	k.mu.Lock()
	defer k.mu.Unlock()
	st := k.stat(host + PathTemplate(path))
	if st == nil || st.linked {
		return
	}
	if st.clients == nil {
		st.clients = map[uint64]struct{}{}
	}
	if len(st.clients) < knownMinClient {
		st.clients[client] = struct{}{}
	}
}

func (k *Known) Has(host, path string) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	st := k.m[host+PathTemplate(path)]
	return st != nil && (st.linked || len(st.clients) >= knownMinClient)
}

func (k *Known) Len() int {
	k.mu.Lock()
	defer k.mu.Unlock()
	return len(k.m)
}

// PathTemplate は /items/123 → /items/{n} のように、番号や ID を型にまとめる。
func PathTemplate(p string) string {
	segs := strings.Split(p, "/")
	for i, s := range segs {
		switch {
		case s == "":
		case isDigits(s):
			segs[i] = "{n}"
		case len(s) >= 16 && isHexish(s):
			segs[i] = "{id}"
		}
	}
	return strings.Join(segs, "/")
}

func isDigits(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func isHexish(s string) bool {
	for _, r := range s {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F' || r == '-') {
			return false
		}
	}
	return true
}

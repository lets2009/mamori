package detect

import "sync/atomic"

// Switches は管理画面から入れたり切ったりできる守り（マスク）。動いている間に切り替えられる。
type Switches struct {
	Browser         atomic.Bool // ブラウザの見た目の検査（ヘッダー・TLS の癖）
	Wander          atomic.Bool // 回遊の検査（見せていない URL・存在しない URL・速さ）
	Attack          atomic.Bool // 探り・攻撃の書き方（/.env・../ など）
	Login           atomic.Bool // ログインの総当たり対策
	SecurityHeaders atomic.Bool // 応答にセキュリティ用ヘッダーを付ける
	RejectHost      atomic.Bool // 知らない Host を断る
	Challenge       atomic.Bool // 止める代わりに確認画面を出す
}

// SwitchInfo は管理画面に出す 1 行。
type SwitchInfo struct {
	Key  string `json:"key"`
	Name string `json:"name"`
	Desc string `json:"desc"`
	On   bool   `json:"on"`
}

var switchDefs = []struct{ key, name, desc string }{
	{"browser", "ブラウザの見た目の検査", "ブラウザを名乗るのに、ブラウザなら必ず付けるヘッダーが無い・TLS の癖が違う相手の点数を上げる"},
	{"wander", "回遊の検査", "送ったリンクと関係ない URL・存在しない URL ばかり回る相手、人では無理な速さの相手の点数を上げる"},
	{"attack", "探り・攻撃の書き方", "/.env・/.git などを探る、../・UNION SELECT など攻撃の書き方を含む相手を止める"},
	{"login", "ログインの総当たり対策", "ログイン画面を見ずにいきなり送る相手・送りすぎる相手を止める"},
	{"security_headers", "セキュリティ用ヘッダー", "応答に X-Content-Type-Options・Referrer-Policy・HSTS を付ける"},
	{"reject_host", "知らない Host を断る", "設定に無い Host 名へのアクセスを 421 で断る（Host ヘッダーの偽装対策）"},
	{"challenge", "確認画面", "点数が高いだけのページの表示は、止める代わりに「人か確かめる」画面を出す（JavaScript で 1 秒ほど。通ると 12 時間有効）。はっきりした攻撃は今までどおり止める"},
}

func (s *Switches) ptr(key string) *atomic.Bool {
	switch key {
	case "browser":
		return &s.Browser
	case "wander":
		return &s.Wander
	case "attack":
		return &s.Attack
	case "login":
		return &s.Login
	case "security_headers":
		return &s.SecurityHeaders
	case "reject_host":
		return &s.RejectHost
	case "challenge":
		return &s.Challenge
	}
	return nil
}

// NewSwitches はすべて入れた状態で作る。
func NewSwitches() *Switches {
	s := &Switches{}
	for _, d := range switchDefs {
		s.ptr(d.key).Store(true)
	}
	return s
}

// Set は key の守りを入れる・切る。key が無ければ false。
func (s *Switches) Set(key string, on bool) bool {
	p := s.ptr(key)
	if p == nil {
		return false
	}
	p.Store(on)
	return true
}

func (s *Switches) List() []SwitchInfo {
	out := make([]SwitchInfo, 0, len(switchDefs))
	for _, d := range switchDefs {
		out = append(out, SwitchInfo{d.key, d.name, d.desc, s.ptr(d.key).Load()})
	}
	return out
}

// Map は保存用（key → 入／切）。
func (s *Switches) Map() map[string]bool {
	m := map[string]bool{}
	for _, d := range switchDefs {
		m[d.key] = s.ptr(d.key).Load()
	}
	return m
}

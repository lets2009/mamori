package detect

import (
	"crypto/tls"
	"slices"
	"sync"
)

// TLSInfo は TLS の最初の挨拶（ClientHello）から分かる、相手の実装の癖。
// User-Agent は自由に書き換えられるが、こちらは使っている TLS 部品で決まるため
// 「Chrome を名乗る curl」のような偽装が見分けられる。
type TLSInfo struct {
	GREASE  bool     // Chrome・Safari が必ず混ぜる無意味な値（GREASE）があるか
	ALPN    []string // 相手が使えると言った上位プロトコル（h2 / http/1.1）
	Ciphers int
	Exts    int
}

// OffersH2 は相手が HTTP/2 を使えると言ったか。
func (t *TLSInfo) OffersH2() bool { return t != nil && slices.Contains(t.ALPN, "h2") }

func isGREASE(v uint16) bool {
	return v&0x0f0f == 0x0a0a && byte(v>>8) == byte(v)
}

// FromHello は ClientHello から TLSInfo を作る。
func FromHello(h *tls.ClientHelloInfo) TLSInfo {
	info := TLSInfo{ALPN: append([]string(nil), h.SupportedProtos...), Ciphers: len(h.CipherSuites), Exts: len(h.Extensions)}
	for _, c := range h.CipherSuites {
		if isGREASE(c) {
			info.GREASE = true
		}
	}
	for _, e := range h.Extensions {
		if isGREASE(e) {
			info.GREASE = true
		}
	}
	return info
}

// TLSRegistry は接続（相手のアドレス）ごとに TLSInfo を覚えておく。
type TLSRegistry struct{ m sync.Map }

func NewTLSRegistry() *TLSRegistry { return &TLSRegistry{} }

// Wrap は tls.Config に ClientHello の記録を差し込む。
func (r *TLSRegistry) Wrap(cfg *tls.Config) *tls.Config {
	prev := cfg.GetConfigForClient
	cfg.GetConfigForClient = func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		if h.Conn != nil {
			info := FromHello(h)
			r.m.Store(h.Conn.RemoteAddr().String(), &info)
		}
		if prev != nil {
			return prev(h)
		}
		return nil, nil
	}
	return cfg
}

func (r *TLSRegistry) Get(remoteAddr string) *TLSInfo {
	v, ok := r.m.Load(remoteAddr)
	if !ok {
		return nil
	}
	return v.(*TLSInfo)
}

func (r *TLSRegistry) Forget(remoteAddr string) { r.m.Delete(remoteAddr) }

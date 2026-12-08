package proxy

// 確認画面（人かどうかを確かめる）。
//
// 点数が高いだけで止めるはずの「ページを開く」要求には、403 の代わりにこの画面を出す。
// 画面の JavaScript が小さな計算（SHA-256 で頭の bits ビットが 0 になる数を探す・1 秒ほど）をして送り返すと、
// 12 時間の通行証（署名つきの cookie）を渡して元のページへ戻す。JavaScript を動かせないロボットはここで止まる。
// 通行証は「同じブラウザ（User-Agent）・同じ網（IPv4 は /24、IPv6 は /48）」に結び付け、ほかへは使い回せない。

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"html/template"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	passCookie    = "mamori_pass"
	passTTL       = 12 * time.Hour
	challengeTTL  = 10 * time.Minute
	verifyPath    = "/.mamori/verify"
	defaultPowBit = 16
)

type challenger struct {
	key  []byte
	bits int
	now  func() time.Time
}

// newChallenger は署名の鍵を keyPath から読む（無ければ作って保存する。再起動しても通行証が使えるように）。
func newChallenger(keyPath string, bits int) (*challenger, error) {
	if bits <= 0 {
		bits = defaultPowBit
	}
	c := &challenger{bits: bits, now: time.Now}
	if keyPath != "" {
		if b, err := os.ReadFile(keyPath); err == nil && len(b) >= 32 {
			c.key = b[:32]
			return c, nil
		}
	}
	c.key = make([]byte, 32)
	if _, err := rand.Read(c.key); err != nil {
		return nil, err
	}
	if keyPath != "" {
		if err := os.WriteFile(keyPath, c.key, 0o600); err != nil {
			return nil, err
		}
	}
	return c, nil
}

// clientBind は通行証を結び付ける「同じ網・同じブラウザ」の印。
func clientBind(ip, ua string) string {
	p := net.ParseIP(ip)
	nw := ip
	if p4 := p.To4(); p4 != nil {
		nw = net.IPv4(p4[0], p4[1], p4[2], 0).String() + "/24"
	} else if p != nil {
		nw = (&net.IPNet{IP: p.Mask(net.CIDRMask(48, 128)), Mask: net.CIDRMask(48, 128)}).String()
	}
	h := sha256.Sum256([]byte(nw + "\x00" + ua))
	return hex.EncodeToString(h[:12])
}

func (c *challenger) sign(v any) string {
	b, _ := json.Marshal(v)
	m := hmac.New(sha256.New, c.key)
	m.Write(b)
	return base64.RawURLEncoding.EncodeToString(b) + "." + base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

func (c *challenger) open(tok string, v any) error {
	p, s, ok := strings.Cut(tok, ".")
	if !ok {
		return errors.New("形が違う")
	}
	b, err1 := base64.RawURLEncoding.DecodeString(p)
	sig, err2 := base64.RawURLEncoding.DecodeString(s)
	if err1 != nil || err2 != nil {
		return errors.New("形が違う")
	}
	m := hmac.New(sha256.New, c.key)
	m.Write(b)
	if !hmac.Equal(sig, m.Sum(nil)) {
		return errors.New("署名が違う")
	}
	return json.Unmarshal(b, v)
}

type challengeToken struct {
	N string `json:"n"` // 使い捨ての乱数
	T int64  `json:"t"` // 出した時刻
	B int    `json:"b"` // 求める 0 のビット数
	K string `json:"k"` // clientBind
	U string `json:"u"` // 戻り先（同じサイトのパス）
}

type passToken struct {
	K string `json:"k"`
	E int64  `json:"e"` // 期限
}

// Passed は有効な通行証を持っているか。
func (c *challenger) Passed(r *http.Request, ip string) bool {
	ck, err := r.Cookie(passCookie)
	if err != nil {
		return false
	}
	var p passToken
	if c.open(ck.Value, &p) != nil {
		return false
	}
	return p.K == clientBind(ip, r.UserAgent()) && c.now().Unix() < p.E
}

// leadingZeroBits は頭から何ビット 0 が続くか。
func leadingZeroBits(h [32]byte) int {
	n := 0
	for _, b := range h {
		if b == 0 {
			n += 8
			continue
		}
		for m := byte(0x80); m != 0 && b&m == 0; m >>= 1 {
			n++
		}
		break
	}
	return n
}

// Solve は計算の答えを探す（試験用。ブラウザでは同じことを JavaScript がする）。
func Solve(token string, bits int) uint64 {
	for i := uint64(0); ; i++ {
		if leadingZeroBits(sha256.Sum256([]byte(token+":"+strconv.FormatUint(i, 10)))) >= bits {
			return i
		}
	}
}

func safeReturn(u string) string {
	if !strings.HasPrefix(u, "/") || strings.HasPrefix(u, "//") || strings.HasPrefix(u, "/\\") || len(u) > 2000 {
		return "/"
	}
	return u
}

// Page は確認画面を出す。
func (c *challenger) Page(w http.ResponseWriter, r *http.Request, ip string) {
	nonce := make([]byte, 12)
	rand.Read(nonce)
	tok := c.sign(challengeToken{N: hex.EncodeToString(nonce), T: c.now().Unix(), B: c.bits,
		K: clientBind(ip, r.UserAgent()), U: safeReturn(r.URL.RequestURI())})
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Robots-Tag", "noindex")
	h.Set("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'")
	w.WriteHeader(http.StatusForbidden)
	challengeTmpl.Execute(w, map[string]any{"Token": tok, "Bits": c.bits, "Verify": verifyPath})
}

// Verify は答えを確かめ、合っていれば通行証を渡して元のページへ戻す。
func (c *challenger) Verify(w http.ResponseWriter, r *http.Request, ip string, secure bool) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 8192)
	tok, ans := r.PostFormValue("t"), r.PostFormValue("a")
	var ct challengeToken
	if c.open(tok, &ct) != nil || ct.K != clientBind(ip, r.UserAgent()) ||
		c.now().Sub(time.Unix(ct.T, 0)) > challengeTTL || ct.B < c.bits {
		return false
	}
	if _, err := strconv.ParseUint(ans, 10, 64); err != nil {
		return false
	}
	if leadingZeroBits(sha256.Sum256([]byte(tok+":"+ans))) < ct.B {
		return false
	}
	http.SetCookie(w, &http.Cookie{Name: passCookie, Value: c.sign(passToken{K: ct.K, E: c.now().Add(passTTL).Unix()}),
		Path: "/", MaxAge: int(passTTL.Seconds()), HttpOnly: true, Secure: secure, SameSite: http.SameSiteLaxMode})
	http.Redirect(w, r, safeReturn(ct.U), http.StatusSeeOther)
	return true
}

// 画面。SHA-256 は小さな同期の実装（crypto.subtle は 1 回ごとに非同期で遅く、http では使えないため）。
var challengeTmpl = template.Must(template.New("c").Parse(`<!doctype html><html lang="ja"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex">
<title>確認しています</title>
<style>body{font-family:sans-serif;max-width:30em;margin:4em auto;padding:0 1em;color:#333;text-align:center;line-height:1.7}
.sp{width:2.2em;height:2.2em;margin:1.5em auto;border:.25em solid #ddd;border-top-color:#1565c0;border-radius:50%;animation:r 1s linear infinite}
@keyframes r{to{transform:rotate(360deg)}}small{color:#888}</style>
<h1 style="font-size:1.2em">確認しています</h1>
<div class="sp" id="sp"></div>
<p id="m">アクセスが集中しているため、人によるアクセスかを確かめています。数秒で元のページに戻ります。</p>
<noscript><p><b>JavaScript を有効にしてから、もう一度開いてください。</b></p></noscript>
<form id="f" method="post" action="{{.Verify}}"><input type="hidden" name="t" value="{{.Token}}"><input type="hidden" name="a" id="a"></form>
<p><small>Checking your browser before accessing the site. This takes a few seconds.</small></p>
<script>
(function(){
var K=[1116352408,1899447441,3049323471,3921009573,961987163,1508970993,2453635748,2870763221,3624381080,310598401,607225278,1426881987,1925078388,2162078206,2614888103,3248222580,3835390401,4022224774,264347078,604807628,770255983,1249150122,1555081692,1996064986,2554220882,2821834349,2952996808,3210313671,3336571891,3584528711,113926993,338241895,666307205,773529912,1294757372,1396182291,1695183700,1986661051,2177026350,2456956037,2730485921,2820302411,3259730800,3345764771,3516065817,3600352804,4094571909,275423344,430227734,506948616,659060556,883997877,958139571,1322822218,1537002063,1747873779,1955562222,2024104815,2227730452,2361852424,2428436474,2756734187,3204031479,3329325298];
function sha(s){var b=unescape(encodeURIComponent(s)),l=b.length,w=[],i,j;
for(i=0;i<l;i++)w[i>>2]|=b.charCodeAt(i)<<(24-(i%4)*8);w[l>>2]|=0x80<<(24-(l%4)*8);w[((l+8>>6)<<4)+15]=l*8;
var H=[1779033703,3144134277,1013904242,2773480762,1359893119,2600822924,528734635,1541459225],W=new Array(64);
for(i=0;i<w.length;i+=16){var a=H[0],c=H[1],d=H[2],e=H[3],f=H[4],g=H[5],h=H[6],k=H[7];
for(j=0;j<64;j++){if(j<16)W[j]=w[i+j]|0;else{var x=W[j-15],y=W[j-2];W[j]=(((x>>>7|x<<25)^(x>>>18|x<<14)^(x>>>3))+W[j-16]+((y>>>17|y<<15)^(y>>>19|y<<13)^(y>>>10))+W[j-7])|0;}
var t1=(k+((f>>>6|f<<26)^(f>>>11|f<<21)^(f>>>25|f<<7))+((f&g)^(~f&h))+K[j]+W[j])|0,t2=(((a>>>2|a<<30)^(a>>>13|a<<19)^(a>>>22|a<<10))+((a&c)^(a&d)^(c&d)))|0;
k=h;h=g;g=f;f=(e+t1)|0;e=d;d=c;c=a;a=(t1+t2)|0;}
H[0]=(H[0]+a)|0;H[1]=(H[1]+c)|0;H[2]=(H[2]+d)|0;H[3]=(H[3]+e)|0;H[4]=(H[4]+f)|0;H[5]=(H[5]+g)|0;H[6]=(H[6]+h)|0;H[7]=(H[7]+k)|0;}
return H;}
function zeros(H,bits){for(var i=0;i<8;i++){var v=H[i]>>>0;if(bits<=32)return (v>>>(32-bits))===0;if(v!==0)return false;bits-=32;}return true;}
var t=document.querySelector('input[name=t]').value,bits={{.Bits}},n=0;
function step(){var end=Date.now()+40;while(Date.now()<end){if(zeros(sha(t+':'+n),bits)){document.getElementById('a').value=n;document.getElementById('f').submit();return;}n++;}setTimeout(step,0);}
setTimeout(step,50);
})();
</script>`))

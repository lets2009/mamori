package proxy

import (
	"encoding/json"
	"errors"
	"html/template"
	"log"
	"mime"
	"net"
	"net/http"
	"strings"
	"time"

	"mamori/internal/detect"
	"mamori/internal/netvac"
	"mamori/internal/rules"
)

// AdminHandler は管理用（/・/stats・/health・/api/set）。Tailscale か 127.0.0.1 だけで待ち受けること。
//
// 書き換えの守り：管理画面は外から見えない場所に置く前提だが、管理する人のブラウザを踏み台にした
// 書き換え（CSRF・DNS リバインディング）を防ぐため、
//   - Host が IP アドレス・localhost・Tailscale の名前でなければ断る（リバインディングは自分のドメイン名で来る）
//   - 画面に埋め込んだ合言葉（X-Mamori-Token）と JSON の本文を必須にする（ほかのサイトのフォームからは送れない）
//   - ブラウザが別サイトからと言っている（Sec-Fetch-Site）なら断る
func AdminHandler(s *Server, eng *detect.Engine) http.Handler {
	sig := func(name string) string {
		if t := detect.SignalNames[name]; t != "" {
			return t
		}
		return s.rules.Title(name)
	}
	tmpl := template.Must(adminTmpl.Clone()).Funcs(template.FuncMap{"sig": sig})
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("GET /stats", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(struct {
			Snapshot
			Engine   detect.Stats        `json:"engine"`
			Mode     string              `json:"mode"`
			Switches []detect.SwitchInfo `json:"switches"`
			Vaccines []rules.Info        `json:"vaccines"`
			Rules    []rules.Info        `json:"rules"`
			Net      *netvac.Status      `json:"net_vaccines,omitempty"`
		}{s.stats.Snapshot(), eng.Stats(), s.Mode(), s.sw.List(), s.rules.Vaccines(), s.rules.Rules(), s.netStatus()})
	})
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; frame-ancestors 'none'")
		tmpl.Execute(w, map[string]any{
			"S": s.stats.Snapshot(), "E": eng.Stats(), "Mode": s.Mode(), "Token": s.token,
			"V": s.rules.Vaccines(), "R": s.rules.Rules(), "Sw": s.sw.List(), "Cfg": s.cfg,
			"Saved": s.statePath != "", "Net": s.netStatus(), "Login": s.cfg.AdminPasswordHash != "",
		})
	})
	mux.HandleFunc("POST /api/set", s.apiSet)
	return guardAdmin(newAdminAuth(s.cfg.AdminPasswordHash).wrap(mux))
}

func (s *Server) netStatus() *netvac.Status {
	if s.net == nil {
		return nil
	}
	st := s.net.Status()
	return &st
}

func guardAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := detect.StripPort(r.Host)
		// IP・localhost・点の無い名前（Tailscale の MagicDNS）・*.ts.net だけ。
		// 外のドメイン名を 127.0.0.1 などに向ける攻撃（DNS リバインディング）は、点のあるふつうのドメイン名で来る。
		if net.ParseIP(h) == nil && h != "localhost" && strings.Contains(h, ".") && !strings.HasSuffix(h, ".ts.net") {
			http.Error(w, "管理画面は IP アドレスか Tailscale の名前で開いてください", http.StatusMisdirectedRequest)
			return
		}
		next.ServeHTTP(w, r)
	})
}

type setReq struct {
	Kind  string `json:"kind"` // mode / switch / vaccine / rule
	ID    string `json:"id"`
	Value string `json:"value"`
}

func (s *Server) apiSet(w http.ResponseWriter, r *http.Request) {
	reply := func(code int, saved bool, err error) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		out := map[string]any{"ok": err == nil, "saved": saved}
		if err != nil {
			out["error"] = err.Error()
		}
		json.NewEncoder(w).Encode(out)
	}
	if r.Header.Get("X-Mamori-Token") != s.token {
		reply(http.StatusForbidden, false, errors.New("合言葉が違います。画面を開き直してください"))
		return
	}
	if sfs := r.Header.Get("Sec-Fetch-Site"); sfs != "" && sfs != "same-origin" {
		reply(http.StatusForbidden, false, errors.New("ほかのサイトからは変えられません"))
		return
	}
	if mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); mt != "application/json" {
		reply(http.StatusUnsupportedMediaType, false, errors.New("JSON で送ってください"))
		return
	}
	var q setReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&q); err != nil {
		reply(http.StatusBadRequest, false, errors.New("送られた内容が読めません"))
		return
	}

	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	var err error
	switch q.Kind {
	case "mode":
		if q.Value != "observe" && q.Value != "enforce" {
			err = errors.New("動作は observe か enforce です")
		} else {
			s.enforce.Store(q.Value == "enforce")
		}
	case "switch":
		if q.Value != "on" && q.Value != "off" {
			err = errors.New("on か off です")
		} else if !s.sw.Set(q.ID, q.Value == "on") {
			err = errors.New("その守りはありません")
		}
	case "vaccine", "rule":
		err = s.rules.SetAction(q.Kind == "vaccine", q.ID, rules.Action(q.Value))
	case "netvac":
		if s.net == nil {
			err = errors.New("通信の層のワクチンは使っていません（packet_vaccines）")
		} else if err = s.net.Set(q.ID, netvac.Action(q.Value)); err != nil && !strings.Contains(err.Error(), "見つかりません") &&
			!strings.Contains(err.Error(), "どれか") {
			// 効き方は変えたが nftables に入れられなかった（権限など）。保存はしておく
			s.saveState()
			reply(http.StatusOK, false, errors.New("変えましたが、ルールを入れられませんでした: "+err.Error()))
			return
		}
	default:
		err = errors.New("変えられない項目です")
	}
	if err != nil {
		reply(http.StatusBadRequest, false, err)
		return
	}
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	log.Printf("管理画面で変更: %s %s → %s（%s から）", q.Kind, q.ID, q.Value, ip)
	if err := s.saveState(); err != nil {
		log.Printf("管理画面の設定を保存できません: %v", err)
		reply(http.StatusOK, false, errors.New("変えましたが、保存できませんでした（再起動すると戻ります）: "+err.Error()))
		return
	}
	reply(http.StatusOK, s.statePath != "", nil)
}

var actionNames = map[string]string{
	"allow": "通した", "block": "止めた", "banned": "締め出し中", "would_block": "止めるはず（見るだけ）",
	"reject_host": "Host 違い", "unknown_host": "Host 違い",
	"challenge": "確認画面を出した", "would_challenge": "確認画面を出すはず（見るだけ）",
	"verify_ok": "確認画面を通った", "verify_ng": "確認画面の答えが違った",
}

var effNames = map[rules.Action]string{
	rules.Block: "止める", rules.Observe: "見るだけ", rules.Off: "切る", rules.Allow: "通す", rules.Score: "点数を足す",
	rules.Challenge: "確認する",
}

var adminTmpl = template.Must(template.New("a").Funcs(template.FuncMap{
	"t":      func(t time.Time) string { return t.Local().Format("01/02 15:04:05") },
	"action": func(a string) string { return actionNames[a] },
	"sig":    func(string) string { return "" },
	"eff":    func(a rules.Action) string { return effNames[a] },
	"join":   strings.Join,
}).Parse(`<!doctype html><html lang="ja"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="mamori-token" content="{{.Token}}"><title>mamori</title>
<style>
body{font-family:sans-serif;margin:1.2em;color:#222;max-width:1100px}
h1{font-size:1.4em}h2{font-size:1.1em;margin-top:1.6em;border-bottom:2px solid #eee;padding-bottom:.2em}
table{border-collapse:collapse;margin:.4em 0 1em;width:100%}
td,th{border:1px solid #ddd;padding:.35em .5em;font-size:.9em;text-align:left;vertical-align:top}th{background:#f5f5f5}
.n{text-align:right;white-space:nowrap}.blk{color:#b00}.obs{color:#a60}code{font-size:.85em;word-break:break-all}small{color:#666}
.seg{white-space:nowrap}
.seg button{font:inherit;font-size:.85em;padding:.3em .7em;border:1px solid #bbb;background:#fff;color:#444;cursor:pointer;margin:0}
.seg button:first-child{border-radius:4px 0 0 4px}.seg button:last-of-type{border-radius:0 4px 4px 0}.seg button+button{border-left:none}
.seg button.on{color:#fff;font-weight:bold}
.seg button.on[data-v=block],.seg button.on[data-v=enforce]{background:#c62828;border-color:#c62828}
.seg button.on[data-v=observe]{background:#ef8f00;border-color:#ef8f00}
.seg button.on[data-v=off]{background:#757575;border-color:#757575}
.seg button.on[data-v=on],.seg button.on[data-v=allow],.seg button.on[data-v=score]{background:#2e7d32;border-color:#2e7d32}
.seg button.on[data-v=challenge]{background:#6a1b9a;border-color:#6a1b9a}
.changed{display:none;font-size:.75em;color:#1565c0;margin-left:.4em}.changed.show{display:inline}
.mode{font-size:1.05em;padding:.6em .8em;background:#fafafa;border:1px solid #eee;border-radius:6px}
#toast{position:fixed;right:1em;bottom:1em;background:#333;color:#fff;padding:.6em 1em;border-radius:6px;opacity:0;transition:opacity .3s;max-width:24em}
#toast.err{background:#b00020}#toast.show{opacity:.95}
.cve{white-space:nowrap;margin-right:.4em}
details{margin-top:.2em}summary{cursor:pointer;color:#1565c0;font-size:.85em}
@media (max-width:700px){
 body{margin:.8em}
 table.cards,table.cards tbody,table.cards tr,table.cards td{display:block;width:auto}
 table.cards tr:first-child{display:none}
 table.cards tr{border:1px solid #ddd;border-radius:6px;margin:.6em 0;padding:.5em .6em}
 table.cards td{border:none;padding:.2em 0}
 table.cards td.n{text-align:left;color:#666}table.cards td.n:before{content:"当たり "}
 .seg button{padding:.5em .8em}
}
</style>
<h1>mamori 管理画面{{if .Login}} <form method="post" action="/logout" style="display:inline;float:right"><button style="font-size:.5em;padding:.4em .8em;border:1px solid #bbb;background:#fff;border-radius:4px;cursor:pointer">ログアウト</button></form>{{end}}</h1>
<div class="mode" data-kind="mode" data-id="">動作：<span class="seg">
<button data-v="observe" class="{{if eq .Mode "observe"}}on{{end}}">見るだけ（止めずに記録）</button><button data-v="enforce" class="{{if eq .Mode "enforce"}}on{{end}}">止める</button></span>
{{if not .Saved}}<br><small>保存先（state_path）が無いため、ここで変えた設定は再起動すると戻ります。</small>{{end}}</div>

<h2>マスク（いつも効いている守り）</h2>
<table class="cards"><tr><th>守り</th><th style="width:7em">入／切</th></tr>
{{range .Sw}}<tr data-kind="switch" data-id="{{.Key}}"><td><b>{{.Name}}</b><br><small>{{.Desc}}</small>
{{if eq .Key "login"}}<br><small>対象：<code>{{join $.Cfg.LoginPaths " "}}</code>・サイト全体で 1 分に {{$.Cfg.LoginSurgePerMin}} 回を超えたら急増・1 つの相手から 10 分に {{$.Cfg.LoginMaxPer10Min}} 回まで</small>{{end}}</td>
<td class="seg"><button data-v="on" class="{{if .On}}on{{end}}">入</button><button data-v="off" class="{{if not .On}}on{{end}}">切</button></td></tr>{{end}}
</table>

<h2>ワクチン（脆弱性ごとの守り）</h2>
<table class="cards"><tr><th style="width:6.5em">公表日</th><th>内容</th><th style="width:15em">効き方</th><th style="width:4em">当たり</th></tr>
{{range .V}}<tr data-kind="vaccine" data-id="{{.ID}}"><td>{{.Published}}</td>
<td><b>{{.Name}}</b><br>{{range .CVE}}<code class="cve">{{.}}</code>{{end}}{{if .Note}}<details><summary>くわしく</summary><small>{{.Note}}</small></details>{{end}}</td>
<td class="seg">{{$a := .Action}}{{range .Choices}}<button data-v="{{.}}" class="{{if eq . $a}}on{{end}}">{{eff .}}</button>{{end}}<span class="changed{{if ne .Action .Config}} show{{end}}" data-config="{{.Config}}">画面で変更</span></td>
<td class="n" data-hits="vaccine:{{.ID}}">{{.Hits}}</td></tr>{{end}}
</table>

{{with .Net}}<h2>通信の層のワクチン（カーネルの穴）</h2>
<p><small>HTTP として読む前、カーネルの中で起きる穴は、入口（nftables の prerouting）で落とします。mamori 専用のテーブル <code>inet mamori</code> だけを使い、ほかのファイアウォールには触りません。
動いているカーネル：<code>{{if .Kernel}}{{.Kernel}}{{else}}不明（Linux 以外）{{end}}</code>{{if not .Usable}}<br><b class="blk">ルールを入れられません：{{.Error}}</b>（Linux で root か CAP_NET_ADMIN が要ります）{{end}}</small></p>
<table class="cards"><tr><th style="width:6.5em">公表日</th><th>内容</th><th style="width:15em">効き方</th><th style="width:5em">落とした数</th></tr>
{{range .Vaccines}}<tr data-kind="netvac" data-id="{{.ID}}"><td>{{.Published}}</td>
<td><b>{{.Name}}</b><br>{{range .CVE}}<code class="cve">{{.}}</code>{{end}}<br><small data-hits="netst:{{.ID}}">{{.Status}}</small>{{if .Note}}<details><summary>くわしく</summary><small>{{.Note}}</small></details>{{end}}</td>
<td class="seg">{{$a := .Action}}<button data-v="block" class="{{if eq $a "block"}}on{{end}}">落とす</button><button data-v="observe" class="{{if eq $a "observe"}}on{{end}}">数えるだけ</button><button data-v="off" class="{{if eq $a "off"}}on{{end}}">切る</button><span class="changed{{if ne .Action .Config}} show{{end}}" data-config="{{.Config}}">画面で変更</span></td>
<td class="n" data-hits="net:{{.ID}}">{{.Packets}}</td></tr>{{end}}
</table>{{end}}

{{if .R}}<h2>自分で足した決まり</h2>
<table class="cards"><tr><th>名前</th><th style="width:15em">効き方</th><th style="width:4em">当たり</th></tr>
{{range .R}}<tr data-kind="rule" data-id="{{.ID}}"><td><b>{{.Name}}</b> <code>{{.ID}}</code></td>
<td class="seg">{{$a := .Action}}{{range .Choices}}<button data-v="{{.}}" class="{{if eq . $a}}on{{end}}">{{eff .}}</button>{{end}}<span class="changed{{if ne .Action .Config}} show{{end}}" data-config="{{.Config}}">画面で変更</span></td>
<td class="n" data-hits="rule:{{.ID}}">{{.Hits}}</td></tr>{{end}}
</table>
<small>決まりの中身（条件）を変えるときは設定ファイルを直して再起動します。</small>{{end}}

<div id="live">
<h2>状況 <small>（{{t .S.Started}} から・30 秒ごとに更新）</small></h2>
<p>受付 {{.S.Requests}} 件・止めた {{.S.Blocked}} 件・止めるはずだった {{.S.WouldBlk}} 件・締め出し {{.S.NewBans}} 回・覚えている相手 {{.E.Clients}}・普通にあるパス {{.E.KnownPaths}}</p>
<h2>引っかかった理由</h2><table><tr><th>理由</th><th>件数</th></tr>
{{range .S.BySignal}}<tr><td>{{sig .Key}} <code>{{.Key}}</code></td><td class="n">{{.N}}</td></tr>{{end}}</table>
<h2>締め出し中</h2><table><tr><th>相手</th><th>範囲</th><th>期限</th></tr>
{{range $ip, $t := .E.Bans}}<tr><td>{{$ip}}</td><td>IP ごと（はっきりした攻撃）</td><td>{{t $t}}</td></tr>{{end}}
{{range $k, $t := .E.ClientBans}}<tr><td><code>{{$k}}</code></td><td>その相手だけ</td><td>{{t $t}}</td></tr>{{end}}</table>
<h2>多い IP（止めた・止めるはず）</h2><table><tr><th>IP</th><th>件数</th></tr>
{{range .S.TopIPs}}<tr><td>{{.Key}}</td><td class="n">{{.N}}</td></tr>{{end}}</table>
<h2>最近の記録（点数がついたもの）</h2><table><tr><th>時刻</th><th>判定</th><th>点</th><th>IP</th><th>リクエスト</th><th>理由</th><th>番号</th></tr>
{{range .S.Recent}}<tr><td>{{t .Time}}</td><td class="{{if eq .Action "block" "banned"}}blk{{else if eq .Action "would_block"}}obs{{end}}">{{action .Action}}</td>
<td class="n">{{.Score}}</td><td>{{.IP}}</td><td><code>{{.Method}} {{.Host}}{{.Path}}</code> → {{.Status}}<br><code>{{.UA}}</code></td>
<td>{{range .Signals}}{{sig .Name}}（{{.Score}}）<br>{{end}}</td><td>{{.ID}}</td></tr>{{end}}</table>
</div>
<div id="toast"></div>
<script>
const TOKEN = document.querySelector('meta[name=mamori-token]').content;
function toast(msg, err) {
  const t = document.getElementById('toast');
  t.textContent = msg; t.className = 'show' + (err ? ' err' : '');
  clearTimeout(t._h); t._h = setTimeout(() => t.className = '', err ? 6000 : 2500);
}
document.addEventListener('click', async (e) => {
  const b = e.target.closest('.seg button[data-v]');
  if (!b || b.classList.contains('on')) return;
  const row = b.closest('[data-kind]');
  if (row.dataset.kind === 'mode' && b.dataset.v === 'enforce' &&
      !confirm('「止める」にすると、点数の高いアクセスを実際に止めます。よろしいですか？')) return;
  row.querySelectorAll('button').forEach(x => x.disabled = true);
  let j = {}, res;
  try {
    res = await fetch('/api/set', {method: 'POST', headers: {'Content-Type': 'application/json', 'X-Mamori-Token': TOKEN},
      body: JSON.stringify({kind: row.dataset.kind, id: row.dataset.id, value: b.dataset.v})});
    j = await res.json();
  } catch (err) { j = {error: 'mamori に届きませんでした'}; }
  row.querySelectorAll('button').forEach(x => x.disabled = false);
  if (!j.ok && !(res && res.status === 200)) { toast('変えられませんでした：' + (j.error || (res && res.status)), true); return; }
  if (!j.ok) { toast(j.error, true); }
  row.querySelectorAll('.seg button').forEach(x => x.classList.toggle('on', x === b));
  const ch = row.querySelector('.changed');
  if (ch) ch.classList.toggle('show', ch.dataset.config !== b.dataset.v);
  if (j.ok) toast(j.saved ? '変えて保存しました' : '変えました（保存先が無いため、再起動すると戻ります）');
  if (row.dataset.kind === 'netvac') refresh();
});
// 30 秒ごとに状況と当たりの数だけ入れ替える（ページ全体は読み込み直さない）
async function refresh() {
  try {
    const html = await (await fetch(location.pathname, {cache: 'no-store'})).text();
    const doc = new DOMParser().parseFromString(html, 'text/html');
    document.getElementById('live').replaceWith(doc.getElementById('live'));
    doc.querySelectorAll('[data-hits]').forEach(n => {
      const cur = document.querySelector('[data-hits="' + n.dataset.hits + '"]');
      if (cur) cur.textContent = n.textContent;
    });
  } catch (e) {}
}
setInterval(refresh, 30000);
</script>
`))

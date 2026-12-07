package proxy

import (
	"encoding/json"
	"html/template"
	"net/http"
	"time"

	"mamori/internal/detect"
)

// AdminHandler は管理用（/health・/stats・/）。Tailscale か 127.0.0.1 だけで待ち受けること。
func AdminHandler(s *Server, eng *detect.Engine) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("GET /stats", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(struct {
			Snapshot
			Engine detect.Stats `json:"engine"`
			Mode   string       `json:"mode"`
		}{s.stats.Snapshot(), eng.Stats(), s.cfg.Mode})
	})
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		adminTmpl.Execute(w, map[string]any{
			"S": s.stats.Snapshot(), "E": eng.Stats(), "Mode": s.cfg.Mode, "Names": detect.SignalNames,
		})
	})
	return mux
}

var adminTmpl = template.Must(template.New("a").Funcs(template.FuncMap{
	"t":      func(t time.Time) string { return t.Local().Format("01/02 15:04:05") },
	"action": func(a string) string { return actionNames[a] },
}).Parse(`<!doctype html><html lang="ja"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="refresh" content="30"><title>mamori</title>
<style>body{font-family:sans-serif;margin:1.5em;color:#222}table{border-collapse:collapse;margin:.5em 0 1.5em}
td,th{border:1px solid #ccc;padding:.25em .5em;font-size:.9em;text-align:left;vertical-align:top}th{background:#f3f3f3}
.n{text-align:right}.blk{color:#b00}.obs{color:#a60}code{font-size:.85em;word-break:break-all}</style>
<h1>mamori 状況</h1>
<p>動作：<b>{{if eq .Mode "enforce"}}止める（enforce）{{else}}見るだけ（observe）{{end}}</b>　起動 {{t .S.Started}}
受付 {{.S.Requests}} 件・止めた {{.S.Blocked}} 件・止めるはずだった {{.S.WouldBlk}} 件・締め出し {{.S.NewBans}} 回
覚えている相手 {{.E.Clients}}・普通にあるパス {{.E.KnownPaths}}</p>
<h2>引っかかった理由</h2><table><tr><th>理由</th><th>件数</th></tr>
{{range .S.BySignal}}<tr><td>{{index $.Names .Key}} <code>{{.Key}}</code></td><td class="n">{{.N}}</td></tr>{{end}}</table>
<h2>締め出し中の IP</h2><table><tr><th>IP</th><th>期限</th></tr>
{{range $ip, $t := .E.Bans}}<tr><td>{{$ip}}</td><td>{{t $t}}</td></tr>{{end}}</table>
<h2>多い IP（止めた・止めるはず）</h2><table><tr><th>IP</th><th>件数</th></tr>
{{range .S.TopIPs}}<tr><td>{{.Key}}</td><td class="n">{{.N}}</td></tr>{{end}}</table>
<h2>最近の記録（点数がついたもの）</h2><table><tr><th>時刻</th><th>判定</th><th>点</th><th>IP</th><th>リクエスト</th><th>理由</th><th>番号</th></tr>
{{range .S.Recent}}<tr><td>{{t .Time}}</td><td class="{{if eq .Action "block" "banned"}}blk{{else if eq .Action "would_block"}}obs{{end}}">{{action .Action}}</td>
<td class="n">{{.Score}}</td><td>{{.IP}}</td><td><code>{{.Method}} {{.Host}}{{.Path}}</code> → {{.Status}}<br><code>{{.UA}}</code></td>
<td>{{range .Signals}}{{index $.Names .Name}}（{{.Score}}）<br>{{end}}</td><td>{{.ID}}</td></tr>{{end}}</table>
`))

var actionNames = map[string]string{
	"allow": "通した", "block": "止めた", "banned": "締め出し中", "would_block": "止めるはず（見るだけ）",
	"reject_host": "Host 違い", "unknown_host": "Host 違い",
}

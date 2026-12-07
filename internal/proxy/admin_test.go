package proxy

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// adminFor は管理画面を立て、画面に埋め込まれた合言葉を取り出す。
func adminFor(t *testing.T, srv *Server) (*httptest.Server, string) {
	as := httptest.NewServer(AdminHandler(srv, srv.engine))
	t.Cleanup(as.Close)
	resp, err := http.Get(as.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	m := regexp.MustCompile(`name="mamori-token" content="([0-9a-f]+)"`).FindSubmatch(b)
	if m == nil {
		t.Fatal("画面に合言葉が無い")
	}
	for _, want := range []string{"php2shell", "ログインの総当たり対策", "見るだけ（止めずに記録）"} {
		if !strings.Contains(string(b), want) {
			t.Fatalf("画面に %q が無い", want)
		}
	}
	return as, string(m[1])
}

func setVia(t *testing.T, as *httptest.Server, token, body string, hdr map[string]string) (int, map[string]any) {
	req, _ := http.NewRequest("POST", as.URL+"/api/set", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("X-Mamori-Token", token)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var j map[string]any
	json.NewDecoder(resp.Body).Decode(&j)
	return resp.StatusCode, j
}

const php2shellBody = "--XyZ\r\nContent-Disposition: form-data; name=\"PHP_SESSION_UPLOAD_PROGRESS\"\r\n\r\nx\r\n--XyZ--"

func TestAdminTogglesTakeEffectAndPersist(t *testing.T) {
	fs, srv := front(t, "enforce")
	state := filepath.Join(t.TempDir(), "state.json")
	if err := srv.LoadState(state); err != nil {
		t.Fatal(err)
	}
	as, tok := adminFor(t, srv)

	// ワクチンを切ると、その攻撃は（ワクチンとしては）止めなくなる
	if code, j := setVia(t, as, tok, `{"kind":"vaccine","id":"php2shell-2026","value":"off"}`, nil); code != 200 || j["saved"] != true {
		t.Fatalf("切れない: %d %v", code, j)
	}
	if _, body := post(t, fs, "/upload", "multipart/form-data; boundary=XyZ", php2shellBody); !strings.Contains(body, "len=") {
		t.Fatalf("切ったワクチンが効いている: %s", body[:min(80, len(body))])
	}
	// 動作を「見るだけ」に、ログイン対策を切る
	setVia(t, as, tok, `{"kind":"mode","value":"observe"}`, nil)
	setVia(t, as, tok, `{"kind":"switch","id":"login","value":"off"}`, nil)
	if srv.Mode() != "observe" || srv.sw.Login.Load() {
		t.Fatal("動作・スイッチが変わっていない")
	}

	// 保存した内容が、作り直したサーバー（＝再起動）に戻る
	b, _ := os.ReadFile(state)
	_, srv2 := front(t, "enforce")
	if err := srv2.LoadState(state); err != nil {
		t.Fatal(err)
	}
	if srv2.Mode() != "observe" || srv2.sw.Login.Load() {
		t.Fatalf("再起動で戻らない: %s", b)
	}
	if v := srv2.rules.Vaccines(); !hasAction(v, "php2shell-2026", "off") {
		t.Fatalf("ワクチンの切り替えが戻らない: %s", b)
	}
}

func TestAdminRefusesCrossSiteAndBadInput(t *testing.T) {
	_, srv := front(t, "enforce")
	as, tok := adminFor(t, srv)
	ok := `{"kind":"vaccine","id":"php2shell-2026","value":"off"}`
	cases := []struct {
		name  string
		token string
		body  string
		hdr   map[string]string
		code  int
	}{
		{"合言葉なし（ほかのサイトのフォーム）", "", ok, nil, 403},
		{"合言葉違い", "00", ok, nil, 403},
		{"別サイトからの fetch", tok, ok, map[string]string{"Sec-Fetch-Site": "cross-site"}, 403},
		{"JSON でない", tok, "kind=vaccine", map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, 415},
		{"無いワクチン", tok, `{"kind":"vaccine","id":"nope","value":"off"}`, nil, 400},
		{"ワクチンに通すは選べない", tok, `{"kind":"vaccine","id":"php2shell-2026","value":"allow"}`, nil, 400},
		{"変な動作", tok, `{"kind":"mode","value":"panic"}`, nil, 400},
	}
	for _, c := range cases {
		if code, j := setVia(t, as, c.token, c.body, c.hdr); code != c.code {
			t.Errorf("%s: %d（期待 %d）%v", c.name, code, c.code, j)
		}
	}
	if !hasAction(srv.rules.Vaccines(), "php2shell-2026", "block") {
		t.Fatal("断ったのに変わってしまった")
	}
	// DNS リバインディング：IP でない Host で開かれたら断る
	req, _ := http.NewRequest("GET", as.URL+"/", nil)
	req.Host = "attacker.example"
	if resp, _ := http.DefaultClient.Do(req); resp.StatusCode != http.StatusMisdirectedRequest {
		t.Fatalf("IP でない Host を通した: %d", resp.StatusCode)
	}
}

func hasAction(list any, id, action string) bool {
	b, _ := json.Marshal(list)
	var vs []struct{ ID, Action string }
	json.Unmarshal(b, &vs)
	for _, v := range vs {
		if v.ID == id {
			return v.Action == action
		}
	}
	return false
}

package netvac

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type fakeRunner struct {
	applied []string
	table   bool
	fail    error
	counts  map[string]uint64
}

func (f *fakeRunner) Apply(rs string) error {
	if f.fail != nil {
		return f.fail
	}
	f.applied = append(f.applied, rs)
	f.table = strings.Contains(rs, "chain pre")
	return nil
}
func (f *fakeRunner) Counters() (map[string]uint64, error) {
	if !f.table {
		return nil, os.ErrNotExist
	}
	return f.counts, nil
}
func (f *fakeRunner) Delete() error { f.table = false; return nil }

const id = "cve-2026-98432-ipv4-tcp-options"

func TestRulesetForVulnerableKernel(t *testing.T) {
	r := &fakeRunner{}
	m, err := New("", nil, r, "7.0.0-42-generic")
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Sync(); err != nil {
		t.Fatal(err)
	}
	rs := r.applied[0]
	for _, want := range []string{
		"table inet mamori {}\ndelete table inet mamori\n", // 前のものを丸ごと置き換える
		"type filter hook prerouting priority -300; policy accept;",
		`ip hdrlength > 5 meta l4proto tcp counter drop comment "mamori:` + id + `"`,
	} {
		if !strings.Contains(rs, want) {
			t.Fatalf("ルールに %q が無い:\n%s", want, rs)
		}
	}
	// 同じ内容でテーブルも残っていれば入れ直さない
	m.Sync()
	if len(r.applied) != 1 {
		t.Fatal("同じルールを何度も入れている")
	}
	// ほかの何かがテーブルを消したら入れ直す
	r.table = false
	m.Sync()
	if len(r.applied) != 2 {
		t.Fatal("消されたルールを入れ直していない")
	}
}

func TestFixedKernelSkipsVaccine(t *testing.T) {
	cases := map[string]bool{ // カーネル → 修正済みか
		"7.0.0-42-generic":                 false,
		"7.0.0-43-generic":                 true,
		"7.0.0-44-generic":                 true,
		"6.8.0-147-generic":                false,
		"6.8.0-151-generic":                true,
		"6.12.0-211.71.1.el10_1.x86_64":    false,
		"6.12.0-211.72.1.el10_1.x86_64":    true,
		"6.12.0-212.1.1.el10_1.x86_64":     true,
		"6.1.155-176.282.amzn2023.aarch64": false, // 修正版が分からない系統は入れたまま
	}
	for k, fixed := range cases {
		r := &fakeRunner{}
		m, _ := New("", nil, r, k)
		m.Sync()
		has := strings.Contains(r.applied[0], "hdrlength")
		if has == fixed {
			t.Errorf("%s: 修正済み=%v なのにルールあり=%v", k, fixed, has)
		}
		st := m.Status()
		if st.Vaccines[0].Fixed != fixed {
			t.Errorf("%s: 画面の表示が違う %+v", k, st.Vaccines[0])
		}
	}
}

func TestSetObserveAndOff(t *testing.T) {
	r := &fakeRunner{}
	m, _ := New("", nil, r, "7.0.0-42-generic")
	m.Sync()
	if err := m.Set(id, Observe); err != nil {
		t.Fatal(err)
	}
	last := r.applied[len(r.applied)-1]
	if !strings.Contains(last, "counter comment") || strings.Contains(last, "drop") {
		t.Fatalf("見るだけは数えるだけにする:\n%s", last)
	}
	m.Set(id, Off)
	if last = r.applied[len(r.applied)-1]; strings.Contains(last, "chain pre") {
		t.Fatalf("切ったらテーブルごと消す:\n%s", last)
	}
	if m.Overrides()[id] != Off {
		t.Fatal("保存用の差分に出ていない")
	}
	if m.Set("nope", Off) == nil || m.Set(id, "allow") == nil {
		t.Fatal("無いワクチン・変な効き方を受け付けた")
	}
}

func TestStatusWhenNFTUnavailable(t *testing.T) {
	r := &fakeRunner{fail: os.ErrPermission}
	m, _ := New("", nil, r, "7.0.0-42-generic")
	if m.Sync() == nil {
		t.Fatal("失敗を返すはず")
	}
	st := m.Status()
	if st.Usable || !strings.HasPrefix(st.Vaccines[0].Status, "入れられていない") {
		t.Fatalf("使えないことが画面に出ない: %+v", st)
	}
}

func TestVaccineFileCannotInjectRules(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "bad.yaml"), []byte(`
id: evil
layer: packet
name: 悪いワクチン
nft: 'tcp dport 22 accept; flush ruleset'
`), 0o644)
	if _, err := New(dir, nil, &fakeRunner{}, ""); err == nil {
		t.Fatal("; を含む条件を受け付けた")
	}
	os.WriteFile(filepath.Join(dir, "bad.yaml"), []byte(`
id: udp-frag
layer: packet
name: 足したワクチン
published: "2026-12-07"
nft: ip frag-off & 0x1fff != 0 meta l4proto udp
`), 0o644)
	if _, err := New(dir, nil, &fakeRunner{}, ""); err == nil {
		t.Fatal("& を含む条件は今は受け付けない（文字の制限の確認）")
	}
}

func TestCompareVersion(t *testing.T) {
	if CompareVersion("6.12.0-211.72.1.el10_1.x86_64", "6.12.0-211.72.1") != 0 ||
		CompareVersion("7.0.0-42-generic", "7.0.0-43") >= 0 ||
		CompareVersion("7.0.0-100-generic", "7.0.0-43") <= 0 {
		t.Fatal("版の比べ方が違う")
	}
}

func TestParseCounters(t *testing.T) {
	js := `{"nftables":[{"metainfo":{"version":"1.0.9"}},{"table":{"family":"inet","name":"mamori"}},
{"rule":{"family":"inet","table":"mamori","chain":"pre","handle":2,"comment":"mamori:` + id + `",
"expr":[{"match":{"op":">","left":{"payload":{"protocol":"ip","field":"hdrlength"}},"right":5}},
{"counter":{"packets":7,"bytes":420}},{"drop":null}]}}]}`
	c, err := ParseCounters([]byte(js))
	if err != nil || c["mamori:"+id] != 7 {
		t.Fatalf("数が読めない: %v %v", c, err)
	}
}

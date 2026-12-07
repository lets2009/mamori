// Package netvac は「通信の層のワクチン」。カーネルの穴のように、HTTP として読む前（カーネルの中）で
// 起きる攻撃は mamori 本体では止められないので、nftables のルールで入口（prerouting）で落とす。
//
//   - mamori 専用のテーブル inet mamori だけを作り直す。ufw・firewalld・ほかのテーブルには触らない。
//   - 動いているカーネルが修正済みの版なら「不要」として入れない（回避ルールの外し忘れを防ぐ）。
//   - mamori が止まってもルールは残す（守りが途切れないように）。外すのは mamori -net-clear。
package netvac

import (
	"bytes"
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
)

const Table = "mamori"

type Action string

const (
	Block   Action = "block"   // 落とす
	Observe Action = "observe" // 数えるだけ
	Off     Action = "off"
)

// Fixed は「このカーネルなら直っている」の 1 行。Kernel は uname -r に当てる正規表現、Min はその系統の修正版。
type Fixed struct {
	Kernel string `yaml:"kernel"`
	Min    string `yaml:"min"`
	Note   string `yaml:"note,omitempty"`
}

// Vaccine は通信の層のワクチン 1 本。
type Vaccine struct {
	ID        string   `yaml:"id"`
	Layer     string   `yaml:"layer"` // packet
	Name      string   `yaml:"name"`
	CVE       []string `yaml:"cve,omitempty"`
	Published string   `yaml:"published,omitempty"`
	Reference string   `yaml:"reference,omitempty"`
	Note      string   `yaml:"note,omitempty"`
	Action    Action   `yaml:"action"`
	NFT       string   `yaml:"nft"` // nftables の条件（落とす・数えるは mamori が付ける）
	FixedIn   []Fixed  `yaml:"fixed_in,omitempty"`

	cur     Action
	fixedBy string // 修正済みと判断した理由（空なら未修正）
}

// nft の条件に使ってよい文字。ワクチンのファイルから別のルールや命令を差し込めないようにする。
var safeNFT = regexp.MustCompile(`^[a-zA-Z0-9 ._:/<>=!,\-\[\]]+$`)

func (v *Vaccine) prepare() error {
	if v.ID == "" || !regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`).MatchString(v.ID) {
		return fmt.Errorf("通信の層のワクチンの id %q は英小文字・数字・- だけにしてください", v.ID)
	}
	if v.Action == "" {
		v.Action = Block
	}
	if v.Action != Block && v.Action != Observe && v.Action != Off {
		return fmt.Errorf("%s: action は block / observe / off です", v.ID)
	}
	if !safeNFT.MatchString(v.NFT) {
		return fmt.Errorf("%s: nft の条件に使えない文字があります（; { } \" などは不可）", v.ID)
	}
	for _, f := range v.FixedIn {
		if _, err := regexp.Compile(f.Kernel); err != nil {
			return fmt.Errorf("%s: fixed_in の kernel %q: %w", v.ID, f.Kernel, err)
		}
	}
	v.cur = v.Action
	return nil
}

// Runner は nftables を実際に動かす部分（試験では差し替える）。
type Runner interface {
	Apply(ruleset string) error
	Counters() (map[string]uint64, error) // コメント（mamori:<id>）→ 当たったパケット数。テーブルが無ければ os.ErrNotExist
	Delete() error
}

// Manager は通信の層のワクチンをまとめて扱う。
type Manager struct {
	mu        sync.Mutex
	vacs      []*Vaccine
	run       Runner
	kernel    string
	lastErr   error
	applied   string // 最後に入れたルールの組（同じなら入れ直さない）
	appliedAt time.Time
}

//go:embed vaccines/*.yaml
var builtin embed.FS

func parse(b []byte, src string) ([]*Vaccine, error) {
	dec := yaml.NewDecoder(bytes.NewReader(b))
	var out []*Vaccine
	for {
		v := &Vaccine{}
		if err := dec.Decode(v); err != nil {
			if errors.Is(err, io.EOF) {
				return out, nil
			}
			return nil, fmt.Errorf("%s: %w", src, err)
		}
		if v.Layer == "packet" {
			out = append(out, v)
		}
	}
}

// New は組み込みと dir のワクチンを読み、設定の効き方（overrides）を当てる。kernel は uname -r（空なら調べる）。
func New(dir string, overrides map[string]string, run Runner, kernel string) (*Manager, error) {
	byID := map[string]*Vaccine{}
	files, _ := fs.Glob(builtin, "vaccines/*.yaml")
	for _, f := range files {
		b, _ := builtin.ReadFile(f)
		vs, err := parse(b, f)
		if err != nil {
			return nil, err
		}
		for _, v := range vs {
			byID[v.ID] = v
		}
	}
	if dir != "" {
		ents, _ := filepath.Glob(filepath.Join(dir, "*.yaml"))
		for _, f := range ents {
			b, err := os.ReadFile(f)
			if err != nil {
				return nil, err
			}
			vs, err := parse(b, f)
			if err != nil {
				return nil, err
			}
			for _, v := range vs {
				byID[v.ID] = v
			}
		}
	}
	if kernel == "" {
		kernel = KernelRelease()
	}
	m := &Manager{run: run, kernel: kernel}
	for id, a := range overrides {
		v, ok := byID[id]
		if !ok {
			return nil, fmt.Errorf("net_vaccines: %q という通信の層のワクチンはありません", id)
		}
		v.Action = Action(a)
	}
	for _, v := range byID {
		if err := v.prepare(); err != nil {
			return nil, err
		}
		v.fixedBy = fixedBy(v, kernel)
		m.vacs = append(m.vacs, v)
	}
	sort.Slice(m.vacs, func(i, j int) bool { return m.vacs[i].Published > m.vacs[j].Published })
	return m, nil
}

// KernelRelease は動いているカーネルの版（Linux 以外は空）。
func KernelRelease() string {
	if runtime.GOOS != "linux" {
		return ""
	}
	b, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func fixedBy(v *Vaccine, kernel string) string {
	if kernel == "" {
		return ""
	}
	for _, f := range v.FixedIn {
		if regexp.MustCompile(f.Kernel).MatchString(kernel) && CompareVersion(kernel, f.Min) >= 0 {
			return "動いているカーネル " + kernel + " は修正済み（" + f.Min + " 以上）"
		}
	}
	return ""
}

var digits = regexp.MustCompile(`\d+`)

// CompareVersion はカーネルの版を数字の並びとして比べる（6.12.0-211.72.1.el10 と 6.12.0-211.72.1 など）。
func CompareVersion(a, b string) int {
	x, y := digits.FindAllString(a, -1), digits.FindAllString(b, -1)
	for i := 0; i < len(x) && i < len(y); i++ {
		p, _ := strconv.Atoi(x[i])
		q, _ := strconv.Atoi(y[i])
		if p != q {
			if p < q {
				return -1
			}
			return 1
		}
	}
	switch {
	case len(x) < len(y):
		return -1
	case len(x) > len(y):
		return 0 // 修正版の数字を全部満たしていれば、後ろの付け足し（el10・generic など）は問わない
	}
	return 0
}

// Ruleset は今の効き方から nftables のルールの組を作る（テーブル inet mamori を丸ごと置き換える）。
func (m *Manager) Ruleset() string {
	var lines []string
	for _, v := range m.vacs {
		if v.fixedBy != "" || v.cur == Off {
			continue
		}
		verdict := " counter drop"
		if v.cur == Observe {
			verdict = " counter"
		}
		lines = append(lines, "    "+v.NFT+verdict+` comment "mamori:`+v.ID+`"`)
	}
	var b strings.Builder
	// 「作ってから消す」ので、テーブルがあってもなくても失敗しない
	fmt.Fprintf(&b, "table inet %s {}\ndelete table inet %s\n", Table, Table)
	if len(lines) == 0 {
		return b.String()
	}
	fmt.Fprintf(&b, "table inet %s {\n  chain pre {\n    type filter hook prerouting priority -300; policy accept;\n%s\n  }\n}\n",
		Table, strings.Join(lines, "\n"))
	return b.String()
}

// Sync はルールを入れる（前と同じで、テーブルも残っていれば何もしない）。
func (m *Manager) Sync() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	rs := m.Ruleset()
	if rs == m.applied {
		if _, err := m.run.Counters(); err == nil || !strings.Contains(rs, "chain pre") {
			return nil
		}
		// テーブルが消されている（nftables の flush など）→ 入れ直す
	}
	err := m.run.Apply(rs)
	m.lastErr = err
	if err == nil {
		m.applied = rs
		m.appliedAt = time.Now()
	}
	return err
}

// Run は 5 分ごとに、ルールが消されていないかを見て入れ直す。
func (m *Manager) Run(ctx context.Context) {
	t := time.NewTicker(5 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			m.Sync()
		}
	}
}

// Set は管理画面から効き方を変えて、すぐ入れ直す。
func (m *Manager) Set(id string, a Action) error {
	if a != Block && a != Observe && a != Off {
		return errors.New("block / observe / off のどれかです")
	}
	m.mu.Lock()
	var hit *Vaccine
	for _, v := range m.vacs {
		if v.ID == id {
			hit = v
		}
	}
	if hit == nil {
		m.mu.Unlock()
		return fmt.Errorf("%q が見つかりません", id)
	}
	hit.cur = a
	m.mu.Unlock()
	return m.Sync()
}

// Overrides は保存用（設定と違う効き方のものだけ）。
func (m *Manager) Overrides() map[string]Action {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string]Action{}
	for _, v := range m.vacs {
		if v.cur != v.Action {
			out[v.ID] = v.cur
		}
	}
	return out
}

// SetQuiet は保存した設定を起動時に当てる（入れ直しは呼び出し側が Sync する）。
func (m *Manager) SetQuiet(id string, a Action) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, v := range m.vacs {
		if v.ID == id && (a == Block || a == Observe || a == Off) {
			v.cur = a
			return true
		}
	}
	return false
}

// Info は管理画面に出す 1 行。
type Info struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	CVE       []string `json:"cve,omitempty"`
	Published string   `json:"published,omitempty"`
	Note      string   `json:"note,omitempty"`
	Action    Action   `json:"action"`
	Config    Action   `json:"configured"`
	Status    string   `json:"status"`
	Packets   uint64   `json:"packets"`
	Fixed     bool     `json:"fixed"`
}

type Status struct {
	Kernel    string    `json:"kernel"`
	Usable    bool      `json:"usable"`
	Error     string    `json:"error,omitempty"`
	AppliedAt time.Time `json:"applied_at"`
	Vaccines  []Info    `json:"vaccines"`
}

func (m *Manager) Status() Status {
	counts, cerr := m.run.Counters()
	m.mu.Lock()
	defer m.mu.Unlock()
	st := Status{Kernel: m.kernel, Usable: m.lastErr == nil, AppliedAt: m.appliedAt}
	if m.lastErr != nil {
		st.Error = m.lastErr.Error()
	}
	for _, v := range m.vacs {
		in := Info{ID: v.ID, Name: v.Name, CVE: v.CVE, Published: v.Published, Note: v.Note,
			Action: v.cur, Config: v.Action, Fixed: v.fixedBy != ""}
		in.Packets = counts["mamori:"+v.ID]
		switch {
		case v.fixedBy != "":
			in.Status = "不要：" + v.fixedBy
		case v.cur == Off:
			in.Status = "切っている"
		case m.lastErr != nil:
			in.Status = "入れられていない（" + m.lastErr.Error() + "）"
		case cerr != nil:
			in.Status = "入れたはずのルールが見当たらない（5 分以内に入れ直します）"
		case v.cur == Block:
			in.Status = "落としている"
		default:
			in.Status = "数えるだけ（落とさない）"
		}
		st.Vaccines = append(st.Vaccines, in)
	}
	return st
}

// Clear は mamori のテーブルを消す（mamori -net-clear）。
func (m *Manager) Clear() error { return m.run.Delete() }

// NFT は本物の nft コマンドを使う Runner。
type NFT struct{ Path string }

func (n NFT) bin() string {
	if n.Path != "" {
		return n.Path
	}
	for _, p := range []string{"/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft"} {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return "nft"
}

func (n NFT) Apply(ruleset string) error {
	if runtime.GOOS != "linux" {
		return errors.New("Linux 以外では使えません")
	}
	cmd := exec.Command(n.bin(), "-f", "-")
	cmd.Stdin = strings.NewReader(ruleset)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("nft: %v %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (n NFT) Delete() error {
	return n.Apply(fmt.Sprintf("table inet %s {}\ndelete table inet %s\n", Table, Table))
}

func (n NFT) Counters() (map[string]uint64, error) {
	if runtime.GOOS != "linux" {
		return nil, os.ErrNotExist
	}
	out, err := exec.Command(n.bin(), "-j", "list", "table", "inet", Table).Output()
	if err != nil {
		return nil, os.ErrNotExist
	}
	return ParseCounters(out)
}

// ParseCounters は nft -j list の出力から、コメントごとのパケット数を取り出す。
func ParseCounters(js []byte) (map[string]uint64, error) {
	var doc struct {
		Nftables []map[string]json.RawMessage `json:"nftables"`
	}
	if err := json.Unmarshal(js, &doc); err != nil {
		return nil, err
	}
	out := map[string]uint64{}
	for _, item := range doc.Nftables {
		raw, ok := item["rule"]
		if !ok {
			continue
		}
		var rule struct {
			Comment string            `json:"comment"`
			Expr    []json.RawMessage `json:"expr"`
		}
		if json.Unmarshal(raw, &rule) != nil || !strings.HasPrefix(rule.Comment, "mamori:") {
			continue
		}
		for _, e := range rule.Expr {
			var c struct {
				Counter *struct {
					Packets uint64 `json:"packets"`
				} `json:"counter"`
			}
			if json.Unmarshal(e, &c) == nil && c.Counter != nil {
				out[rule.Comment] += c.Counter.Packets
			}
		}
	}
	return out, nil
}

// IDs は一覧（試験・確認用）。
func (m *Manager) IDs() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []string
	for _, v := range m.vacs {
		out = append(out, v.ID)
	}
	return slices.Clone(out)
}

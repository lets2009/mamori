package proxy

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"time"

	"mamori/internal/netvac"
	"mamori/internal/rules"
)

// State は管理画面で変えた設定。設定ファイル（YAML）の上に重ねる。
// 設定ファイルは人が書くもの、こちらは画面で切り替えたもの、と分けておく。
type State struct {
	Mode     string                   `json:"mode,omitempty"`
	Switches map[string]bool          `json:"switches,omitempty"`
	Vaccines map[string]rules.Action  `json:"vaccines,omitempty"`
	Rules    map[string]rules.Action  `json:"rules,omitempty"`
	Net      map[string]netvac.Action `json:"net_vaccines,omitempty"`
	Updated  time.Time                `json:"updated"`
}

// LoadState は保存した設定を読み、サーバーに当てる。ファイルが無ければ何もしない。
func (s *Server) LoadState(path string) error {
	s.statePath = path
	if path == "" {
		return nil
	}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var st State
	if err := json.Unmarshal(b, &st); err != nil {
		return fmt.Errorf("%s が壊れています: %w", path, err)
	}
	if st.Mode == "observe" || st.Mode == "enforce" {
		s.enforce.Store(st.Mode == "enforce")
	}
	for k, on := range st.Switches {
		if !s.sw.Set(k, on) {
			log.Printf("保存した設定の %q は今は無いので無視します", k)
		}
	}
	for id, a := range st.Vaccines {
		if err := s.rules.SetAction(true, id, a); err != nil {
			log.Printf("保存した設定のワクチン: %v（無視します）", err)
		}
	}
	for id, a := range st.Rules {
		if err := s.rules.SetAction(false, id, a); err != nil {
			log.Printf("保存した設定の決まり: %v（無視します）", err)
		}
	}
	for id, a := range st.Net {
		if s.net == nil || !s.net.SetQuiet(id, a) {
			log.Printf("保存した設定の通信の層のワクチン %q は今は使えないので無視します", id)
		}
	}
	log.Printf("管理画面で変えた設定を読みました（%s・%s 保存）", path, st.Updated.Local().Format("01/02 15:04"))
	return nil
}

// saveState は今の設定を書く（途中で落ちても壊れないよう、別名に書いてから置き換える）。
func (s *Server) saveState() error {
	if s.statePath == "" {
		return nil
	}
	st := State{Mode: s.Mode(), Switches: s.sw.Map(), Vaccines: s.rules.Overrides(true),
		Rules: s.rules.Overrides(false), Updated: time.Now()}
	if s.net != nil {
		st.Net = s.net.Overrides()
	}
	b, _ := json.MarshalIndent(st, "", "  ")
	if err := os.MkdirAll(filepath.Dir(s.statePath), 0o750); err != nil {
		return err
	}
	tmp := s.statePath + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o640); err != nil {
		return err
	}
	return os.Rename(tmp, s.statePath)
}

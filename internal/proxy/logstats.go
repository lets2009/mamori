package proxy

import (
	"encoding/json"
	"io"
	"os"
	"sort"
	"sync"
	"time"

	"mamori/internal/detect"
)

// Entry は 1 件の判定記録（JSON Lines で書く）。
type Entry struct {
	Time     time.Time       `json:"time"`
	ID       string          `json:"id,omitempty"`
	IP       string          `json:"ip"`
	Host     string          `json:"host"`
	Method   string          `json:"method"`
	Path     string          `json:"path"`
	Query    string          `json:"query,omitempty"`
	Proto    string          `json:"proto,omitempty"`
	UA       string          `json:"ua"`
	Score    int             `json:"score"`
	Static   int             `json:"static"`
	Behavior int             `json:"behavior"`
	Signals  []detect.Signal `json:"signals,omitempty"`
	Action   string          `json:"action"`
	NewBan   bool            `json:"new_ban,omitempty"`
	BanScope string          `json:"ban_scope,omitempty"` // ip（IP ごと）／client（その相手だけ）
	Status   int             `json:"status"`
}

type Logger struct {
	mu sync.Mutex
	w  io.Writer
	c  io.Closer
}

// OpenLogger は path に追記する。"-" は標準出力、"" は記録しない。
func OpenLogger(path string) (*Logger, error) {
	switch path {
	case "":
		return &Logger{w: io.Discard}, nil
	case "-":
		return &Logger{w: os.Stdout}, nil
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		return nil, err
	}
	return &Logger{w: f, c: f}, nil
}

func (l *Logger) Write(e Entry) {
	b, _ := json.Marshal(e)
	l.mu.Lock()
	l.w.Write(append(b, '\n'))
	l.mu.Unlock()
}

func (l *Logger) Close() error {
	if l.c != nil {
		return l.c.Close()
	}
	return nil
}

const recentMax = 300

// Stats は管理画面用の数え上げ。
type Stats struct {
	mu        sync.Mutex
	Started   time.Time      `json:"started"`
	Requests  int64          `json:"requests"`
	Blocked   int64          `json:"blocked"`
	WouldBlk  int64          `json:"would_block"`
	NewBans   int64          `json:"new_bans"`
	Actions   map[string]int `json:"actions"`
	BySignal  map[string]int `json:"by_signal"`
	ByIP      map[string]int `json:"-"`
	recent    []Entry
	recentPos int
}

func NewStats() *Stats {
	return &Stats{Started: time.Now(), Actions: map[string]int{}, BySignal: map[string]int{}, ByIP: map[string]int{}}
}

func (s *Stats) Add(action string, blocked, newBan bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Requests++
	s.Actions[action]++
	if blocked {
		s.Blocked++
	}
	if action == "would_block" || action == "would_challenge" {
		s.WouldBlk++
	}
	if newBan {
		s.NewBans++
	}
}

func (s *Stats) AddSignals(sig []detect.Signal) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, x := range sig {
		s.BySignal[x.Name]++
	}
}

func (s *Stats) Recent(e Entry) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e.Action != "allow" {
		if len(s.ByIP) > 10000 {
			clear(s.ByIP)
		}
		s.ByIP[e.IP]++
	}
	if len(s.recent) < recentMax {
		s.recent = append(s.recent, e)
		return
	}
	s.recent[s.recentPos] = e
	s.recentPos = (s.recentPos + 1) % recentMax
}

type Count struct {
	Key string `json:"key"`
	N   int    `json:"n"`
}

type Snapshot struct {
	Started  time.Time `json:"started"`
	Requests int64     `json:"requests"`
	Blocked  int64     `json:"blocked"`
	WouldBlk int64     `json:"would_block"`
	NewBans  int64     `json:"new_bans"`
	Actions  []Count   `json:"actions"`
	BySignal []Count   `json:"by_signal"`
	TopIPs   []Count   `json:"top_ips"`
	Recent   []Entry   `json:"recent"`
}

func sorted(m map[string]int, n int) []Count {
	out := make([]Count, 0, len(m))
	for k, v := range m {
		out = append(out, Count{k, v})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].N > out[j].N || out[i].N == out[j].N && out[i].Key < out[j].Key })
	if n > 0 && len(out) > n {
		out = out[:n]
	}
	return out
}

func (s *Stats) Snapshot() Snapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec := make([]Entry, 0, len(s.recent))
	for i := range s.recent { // 新しい順
		idx := (s.recentPos - 1 - i + 2*len(s.recent)) % len(s.recent)
		rec = append(rec, s.recent[idx])
	}
	if len(s.recent) < recentMax {
		rec = rec[:0]
		for i := len(s.recent) - 1; i >= 0; i-- {
			rec = append(rec, s.recent[i])
		}
	}
	return Snapshot{Started: s.Started, Requests: s.Requests, Blocked: s.Blocked, WouldBlk: s.WouldBlk,
		NewBans: s.NewBans, Actions: sorted(s.Actions, 0), BySignal: sorted(s.BySignal, 0),
		TopIPs: sorted(s.ByIP, 20), Recent: rec}
}

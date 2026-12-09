// Package config は mamori の設定ファイル（YAML）を読む。
package config

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"

	"gopkg.in/yaml.v3"

	"mamori/internal/rules"
)

// Site は 1 つの公開サイト（Host 名の組）と、その転送先。
type Site struct {
	Hosts   []string `yaml:"hosts"`
	Backend string   `yaml:"backend"`
}

// Config は設定ファイル全体。
type Config struct {
	ListenHTTP    string `yaml:"listen_http"`
	ListenHTTPS   string `yaml:"listen_https"`
	TLSCert       string `yaml:"tls_cert"`
	TLSKey        string `yaml:"tls_key"`
	RedirectHTTPS bool   `yaml:"redirect_https"`
	AdminListen   string `yaml:"admin_listen"`
	// AdminPasswordHash は管理画面のパスワードの bcrypt（mamori -hash-password で作る）。
	// 空なら管理画面は同じ機械（127.0.0.1）からしか開けない。
	AdminPasswordHash string   `yaml:"admin_password_hash"`
	Mode              string   `yaml:"mode"` // observe | enforce
	Sites             []Site   `yaml:"sites"`
	RejectUnknownHost bool     `yaml:"reject_unknown_host"`
	AllowCIDRs        []string `yaml:"allow_cidrs"`
	// TrustedProxies は mamori の前に別の HTTPS の入口（nginx など）があるときの、その入口の IP の範囲。
	// ここから来たときだけ X-Real-IP を本当の接続元、X-Forwarded-Proto: https を HTTPS として信じる。
	TrustedProxies  []string `yaml:"trusted_proxies"`
	BlockScore      int      `yaml:"block_score"`
	BanAfterBlocks  int      `yaml:"ban_after_blocks"`
	BanMinutes      int      `yaml:"ban_minutes"`
	MinChromeMajor  int      `yaml:"min_chrome_major"`
	MinFirefoxMajor int      `yaml:"min_firefox_major"`
	VerifyGoodBots  bool     `yaml:"verify_good_bots"`
	SecurityHeaders bool     `yaml:"security_headers"`
	MaxBodyMB       int      `yaml:"max_body_mb"`
	LogPath         string   `yaml:"log_path"`
	StatePath       string   `yaml:"state_path"` // 管理画面で変えた設定の保存先（既定は設定ファイルの隣）
	LearnPath       string   `yaml:"learn_path"` // 覚えた「普通にあるパス」の保存先（既定は state_path の隣の known.json）

	// 決まり・ワクチン
	Rules      []*rules.Rule     `yaml:"rules"`
	Vaccines   map[string]string `yaml:"vaccines"`    // ワクチンの id → block / observe / off
	VaccineDir string            `yaml:"vaccine_dir"` // 追加のワクチンを置くフォルダ
	BodyScanKB int               `yaml:"body_scan_kb"`

	// 確認画面（止める代わりに人か確かめる）
	Challenge     bool `yaml:"challenge"`
	ChallengeBits int  `yaml:"challenge_bits"` // 計算の重さ（16 で 1 秒ほど）

	// 通信の層のワクチン（nftables。Linux で root か CAP_NET_ADMIN が要る）
	PacketVaccines bool              `yaml:"packet_vaccines"`
	NetVaccines    map[string]string `yaml:"net_vaccines"` // id → block / observe / off

	// ログインの総当たり対策（マスク）
	LoginPaths       []string `yaml:"login_paths"`
	LoginMaxPer10Min int      `yaml:"login_max_per_10min"`
	// 1 つの IP から（User-Agent を変えても）10 分に送れるログインの数。0 なら login_max_per_10min の 3 倍
	LoginMaxPer10MinIP int `yaml:"login_max_per_10min_ip"`
	LoginSurgePerMin   int `yaml:"login_surge_per_min"`
}

// Default は既定値を入れた設定。
func Default() *Config {
	return &Config{
		ListenHTTP:        ":80",
		AdminListen:       "127.0.0.1:9900",
		Mode:              "observe",
		RejectUnknownHost: true,
		AllowCIDRs:        []string{"127.0.0.0/8", "::1/128", "100.64.0.0/10"},
		BlockScore:        12,
		BanAfterBlocks:    3,
		BanMinutes:        30,
		MinChromeMajor:    110,
		MinFirefoxMajor:   100,
		VerifyGoodBots:    true,
		SecurityHeaders:   true,
		MaxBodyMB:         50,
		LogPath:           "-",
		BodyScanKB:        1024,
		Challenge:         true,
		ChallengeBits:     16,
		PacketVaccines:    true, // Next.js の Server Actions の上限（既定 1MB）まで読めば、詰め物で逃げられない
		LoginPaths:        []string{"/login", "/wp-login.php", "/admin/login", "/admins/login", "/user/login", "/users/sign_in"},
		LoginMaxPer10Min:  10,
		LoginSurgePerMin:  60,
	}
}

// Load は設定ファイルを読み、既定値で埋めて検査する。
func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c := Default()
	if err := yaml.Unmarshal(b, c); err != nil {
		return nil, fmt.Errorf("設定ファイルの形式が正しくありません: %w", err)
	}
	return c, c.Validate()
}

// Validate は設定の矛盾を調べる。
func (c *Config) Validate() error {
	if c.Mode != "observe" && c.Mode != "enforce" {
		return fmt.Errorf("mode は observe か enforce です（%q）", c.Mode)
	}
	if len(c.Sites) == 0 {
		return errors.New("sites が 1 つもありません")
	}
	seen := map[string]bool{}
	for i, s := range c.Sites {
		if len(s.Hosts) == 0 {
			return fmt.Errorf("sites[%d] に hosts がありません", i)
		}
		u, err := url.Parse(s.Backend)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("sites[%d] の backend が正しくありません: %q", i, s.Backend)
		}
		for _, h := range s.Hosts {
			h = strings.ToLower(h)
			if seen[h] {
				return fmt.Errorf("host %q が 2 回出てきます", h)
			}
			seen[h] = true
		}
	}
	if (c.TLSCert == "") != (c.TLSKey == "") {
		return errors.New("tls_cert と tls_key は両方そろえてください")
	}
	if c.ListenHTTPS != "" && c.TLSCert == "" {
		return errors.New("listen_https には tls_cert / tls_key が必要です")
	}
	for _, s := range c.TrustedProxies {
		if _, _, err := net.ParseCIDR(s); err != nil {
			return fmt.Errorf("trusted_proxies の %q が正しくありません", s)
		}
	}
	for _, s := range c.AllowCIDRs {
		if _, _, err := net.ParseCIDR(s); err != nil {
			return fmt.Errorf("allow_cidrs の %q が正しくありません", s)
		}
	}
	if c.AdminPasswordHash != "" && !strings.HasPrefix(c.AdminPasswordHash, "$2") {
		return errors.New("admin_password_hash は bcrypt（$2 で始まる）にしてください。mamori -hash-password で作れます")
	}
	if c.BlockScore <= 0 {
		return errors.New("block_score は 1 以上にしてください")
	}
	return nil
}

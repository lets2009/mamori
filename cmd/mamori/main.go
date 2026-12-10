// mamori は nginx / Apache の前に立ち、怪しいリクエストだけを止める逆プロキシ。
package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/bcrypt"

	"mamori/internal/config"
	"mamori/internal/detect"
	"mamori/internal/netvac"
	"mamori/internal/proxy"
	"mamori/internal/rules"
)

var version = "dev"

func main() {
	cfgPath := flag.String("config", "/etc/mamori/mamori.yaml", "設定ファイル")
	check := flag.Bool("check", false, "設定ファイルを検査して終わる")
	showVer := flag.Bool("version", false, "版を表示")
	listVac := flag.Bool("vaccines", false, "ワクチンの一覧と効き方を表示して終わる")
	hashPW := flag.Bool("hash-password", false, "標準入力から読んだパスワードの bcrypt を表示して終わる（admin_password_hash に書く）")
	netClear := flag.Bool("net-clear", false, "通信の層のワクチン（nftables のテーブル inet mamori）を外して終わる")
	flag.Parse()
	if *showVer {
		fmt.Println("mamori", version)
		return
	}
	if *hashPW {
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		pw := strings.TrimRight(line, "\r\n")
		if len(pw) < 12 {
			log.Fatal("パスワードは 12 文字以上にしてください")
		}
		h, err := bcrypt.GenerateFromPassword([]byte(pw), 12)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println(string(h))
		return
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		log.Fatalf("設定: %v", err)
	}
	set, err := rules.New(cfg.Rules, cfg.Vaccines, cfg.VaccineDir)
	if err != nil {
		log.Fatalf("決まり・ワクチン: %v", err)
	}
	var nm *netvac.Manager
	if cfg.PacketVaccines {
		if nm, err = netvac.New(cfg.VaccineDir, cfg.NetVaccines, netvac.NFT{}, ""); err != nil {
			log.Fatalf("通信の層のワクチン: %v", err)
		}
	}
	if *netClear {
		if err := (netvac.NFT{}).Delete(); err != nil {
			log.Fatalf("外せません: %v", err)
		}
		fmt.Println("テーブル inet mamori を外しました")
		return
	}
	if *listVac {
		for _, v := range set.Vaccines() {
			fmt.Printf("%-10s %-8s %-32s %s %s\n", v.Published, v.Action, v.ID, v.Name, strings.Join(v.CVE, " "))
		}
		if nm != nil {
			for _, v := range nm.Status().Vaccines {
				fmt.Printf("%-10s %-8s %-32s [通信の層] %s %s\n", v.Published, v.Action, v.ID, v.Name, strings.Join(v.CVE, " "))
			}
		}
		return
	}
	if *check {
		fmt.Printf("設定は正しく読めました（決まり %d・ワクチン %d）\n", len(set.Rules()), len(set.Vaccines()))
		return
	}

	var allow []*net.IPNet
	for _, c := range cfg.AllowCIDRs {
		_, n, _ := net.ParseCIDR(c)
		allow = append(allow, n)
	}
	statePath := cfg.StatePath
	if statePath == "" {
		statePath = filepath.Join(filepath.Dir(*cfgPath), "mamori-state.json")
	}
	if statePath == "-" { // 保存しない
		statePath = ""
	}
	learnPath := cfg.LearnPath
	if learnPath == "" && statePath != "" {
		learnPath = filepath.Join(filepath.Dir(statePath), "known.json")
	}
	if learnPath == "-" {
		learnPath = ""
	}
	sw := detect.NewSwitches()
	sw.SecurityHeaders.Store(cfg.SecurityHeaders)
	sw.RejectHost.Store(cfg.RejectUnknownHost)
	eng := detect.New(detect.Options{
		BlockScore: cfg.BlockScore, BanAfterBlocks: cfg.BanAfterBlocks,
		BanDuration: time.Duration(cfg.BanMinutes) * time.Minute, MinChromeMajor: cfg.MinChromeMajor,
		MinFirefoxMajor: cfg.MinFirefoxMajor, VerifyGoodBots: cfg.VerifyGoodBots, AllowCIDRs: allow,
		LoginPaths: cfg.LoginPaths, LoginMaxPer10Min: cfg.LoginMaxPer10Min, LoginMaxPer10MinIP: cfg.LoginMaxPer10MinIP, LoginSurgePerMin: cfg.LoginSurgePerMin,
		Switches: sw, LearnPath: learnPath,
	})
	if n, err := eng.LoadLearned(); err != nil {
		log.Printf("覚えたパスを読めません（最初から覚え直します）: %v", err)
	} else if n > 0 {
		log.Printf("覚えた「普通にあるパス」を %d 件読みました（%s）", n, learnPath)
	}
	lg, err := proxy.OpenLogger(cfg.LogPath)
	if err != nil {
		log.Fatalf("記録ファイル: %v", err)
	}
	defer lg.Close()
	reg := detect.NewTLSRegistry()
	srv, err := proxy.New(cfg, eng, set, sw, reg, lg)
	if err != nil {
		log.Fatal(err)
	}
	srv.SetNet(nm)
	sw.Challenge.Store(cfg.Challenge)
	if cfg.Challenge {
		keyPath := ""
		if statePath != "" {
			keyPath = filepath.Join(filepath.Dir(statePath), "challenge.key")
		}
		if err := srv.EnableChallenge(keyPath, cfg.ChallengeBits); err != nil {
			log.Fatalf("確認画面の鍵: %v", err)
		}
	}
	if err := srv.LoadState(statePath); err != nil {
		log.Fatalf("管理画面の設定: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go eng.Run(ctx)
	if nm != nil {
		if err := nm.Sync(); err != nil {
			log.Printf("通信の層のワクチンを入れられません（HTTP の守りは動きます）: %v", err)
		}
		for _, v := range nm.Status().Vaccines {
			log.Printf("通信の層のワクチン %s: %s", v.ID, v.Status)
		}
		go nm.Run(ctx)
	}

	forget := func(c net.Conn, st http.ConnState) {
		if st == http.StateClosed || st == http.StateHijacked {
			reg.Forget(c.RemoteAddr().String())
		}
	}
	newServer := func(addr string, h http.Handler) *http.Server {
		return &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout: 120 * time.Second, IdleTimeout: 120 * time.Second, MaxHeaderBytes: 64 << 10,
			ConnState: forget}
	}

	var servers []*http.Server
	errc := make(chan error, 4)

	if cfg.ListenHTTPS != "" {
		cert, err := tls.LoadX509KeyPair(cfg.TLSCert, cfg.TLSKey)
		if err != nil {
			log.Fatalf("証明書: %v", err)
		}
		hs := newServer(cfg.ListenHTTPS, srv)
		hs.TLSConfig = reg.Wrap(&tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}})
		servers = append(servers, hs)
		go func() { errc <- hs.ListenAndServeTLS("", "") }()
		log.Printf("HTTPS 待ち受け %s", cfg.ListenHTTPS)
	}
	if cfg.ListenHTTP != "" {
		var h http.Handler = srv
		if cfg.RedirectHTTPS && cfg.ListenHTTPS != "" {
			hosts := map[string]bool{}
			for _, st := range cfg.Sites {
				for _, x := range st.Hosts {
					hosts[strings.ToLower(x)] = true
				}
			}
			h = redirectHTTPS(srv, hosts)
		}
		hs := newServer(cfg.ListenHTTP, h)
		servers = append(servers, hs)
		go func() { errc <- hs.ListenAndServe() }()
		log.Printf("HTTP 待ち受け %s", cfg.ListenHTTP)
	}
	if cfg.AdminListen != "" {
		as := &http.Server{Addr: cfg.AdminListen, Handler: proxy.AdminHandler(srv, eng), ReadHeaderTimeout: 10 * time.Second}
		servers = append(servers, as)
		// 管理画面を開けなくても（起動直後で Tailscale のアドレスがまだ無い・ポートが使用中など）、
		// 公開側は止めない。開けるまでやり直す。
		go serveWithRetry(ctx, "管理画面", as.ListenAndServe, 10*time.Second)
		log.Printf("管理画面 http://%s/", cfg.AdminListen)
	}
	log.Printf("mamori %s 起動（動作: %s）", version, srv.Mode())

	exit := 0
	select {
	case <-ctx.Done():
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			log.Printf("停止: %v", err)
			exit = 1 // 公開側の待ち受けが落ちた：異常終了にして、再起動の仕組み（systemd・Docker）に任せる
		}
	}
	sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, s := range servers {
		s.Shutdown(sctx)
	}
	os.Exit(exit)
}

// serveWithRetry は serve（ListenAndServe など）が失敗しても、止められるまで wait おきにやり直す。
func serveWithRetry(ctx context.Context, name string, serve func() error, wait time.Duration) {
	for {
		err := serve()
		if errors.Is(err, http.ErrServerClosed) || ctx.Err() != nil {
			return
		}
		log.Printf("%sを開けません（%v）。%s後にやり直します", name, err, wait)
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// redirectHTTPS は証明書の更新（/.well-known/acme-challenge/）だけ通し、ほかは HTTPS へ移す。
func redirectHTTPS(next http.Handler, hosts map[string]bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/.well-known/acme-challenge/") || !hosts[detect.StripPort(r.Host)] {
			next.ServeHTTP(w, r)
			return
		}
		http.Redirect(w, r, "https://"+detect.StripPort(r.Host)+r.URL.RequestURI(), http.StatusMovedPermanently)
	})
}

# mamori（まもり）

nginx / Apache の**前に立ち、怪しいリクエストだけを止める**逆プロキシです。Go で書いた実行ファイル 1 つで動きます。

```
利用者 ─443→ [mamori] ─127.0.0.1:8080→ nginx / Apache（今のまま）
```

攻撃の「書き方」を大量の規則で探す WAF（ModSecurity など）とは考え方が違います。
**「人がブラウザで普通に見ているなら、こうはならない」** を点数にして見分けます。そのため規則の調整がほとんどいらず、誤検知も起きにくい作りです。

## 見ているもの

### 1. 振る舞い：送ったリンクと関係ない所ばかりに来る
- mamori は後ろのサーバーが返した HTML を読み、**その相手に見せたリンク**（a・link・script・img・form など）を覚えます。
- 人はリンクをたどって動くので、たいていのアクセスは「見せた URL」か「サイトで普通にある URL」に収まります。
- スキャナーや乱暴なクローラーは、見せていない URL（`/admin/`、`/backup.zip`、当て推量の URL）を次々に叩きます。これを数えます。
- 「サイトで普通にある URL」は、どこかのページにリンクがあったか、問題のない 5 人以上に正常に返した URL として自動で覚えます（`/items/123` は `/items/{n}` の型にまとめます）。
- 一緒に見るもの：存在しない URL を続けて叩く、見ていないページから来たと名乗る（Referer の偽装）、ページを見ずにいきなり POST、10 秒で 20 ページ以上、ページだけ取って画像や CSS を取らない。

### 2. 見た目：HTTP としては正しいが、普通はありえない
- **Chrome を名乗るのに、Chrome が必ず送るヘッダー**（`sec-ch-ua`、`Sec-Fetch-*`、`Accept-Language`）**が無い。**
- **TLS の癖が名乗りと違う**：Chrome や Safari は TLS の最初の挨拶に必ず GREASE という値を混ぜますが、curl や Python は混ぜません。User-Agent を Chrome に書き換えても、ここで見分けられます。
- Chrome を名乗るのに HTTP/2 を使えないと言っている、とても古い版、Host が IP、絶対 URL の書き方。
- 検索エンジンを名乗る偽物（逆引き→正引きで本物の Googlebot / Bingbot かを確かめます。本物は通します）。

### 3. はっきりした攻撃
- `/.env`、`/.git`、`phpinfo`、`*.bak` など、正当な用途の無い場所への探り。
- `../`、`UNION SELECT`、`${jndi:` などの攻撃の書き方（2 回まで URL デコードして見ます）。
- 攻撃ツール（sqlmap・nuclei・zgrab など）の名乗り、TRACE などのメソッド。

### 点数のため方
- **見た目の点数は積み上げません**（毎回同じなので、その回だけ数えます）。そのため、会社の TLS 検査プロキシ越しの本物の Chrome のように「少しだけ変」な相手が、何度来ても止まることはありません。
- **振る舞いの点数は相手（IP＋User-Agent）ごとに積み上げ**、10 分で半分に減ります。
- 合計が `block_score`（既定 12）以上で止め、10 分に 3 回止めたら IP ごと 30 分締め出します。

## マスクとワクチン

守りを 2 種類に分けています。

| | マスク | ワクチン |
|---|---|---|
| 何に効く | どんな攻撃にも広く効く | 脆弱性 1 件ごとに、狙い撃ちで効く |
| 中身 | 上の「振る舞い」「見た目」「はっきりした攻撃」と、下の「そのほかの守り」、ログインの総当たり対策 | 手口の決まった攻撃の形（URL・ヘッダー・本文） |
| 増やし方 | mamori 本体の更新 | YAML のファイルを 1 つ置いて再起動 |

### ワクチン
`mamori -config ... -vaccines` で一覧が見られます。組み込みは次の 15 本です（公表日の新しい順）。

| 公表日 | 内容 | CVE |
|---|---|---|
| 2026-10-28 | WordPress 更新中の作業フォルダから wp-config.php を差し替える | CVE-2026-119977 |
| 2026-10-21 | PHP の session.upload_progress を使った乗っ取り（php2shell。進み具合のフィールド・数百のフィールド・chunked・ファイル名への埋め込み） | CVE-2026-109618/109619 |
| 2025-12-03 | React Server Components（Next.js）の Server Actions を使った乗っ取り（各社の WAF ルールと同じ所を見る） | CVE-2025-55182 |
| 2025-12-03 | 同上の回避（1MB を超える・長さ不明の Server Actions への送信） | CVE-2025-55182 |
| 2025-03-21 | Next.js の認証用 middleware を素通りさせるヘッダー | CVE-2025-29927 |
| 2024-06-06 | PHP-CGI の引数の差し込み | CVE-2024-4577 |
| 2022-06-02 | URL に式を埋め込む攻撃（Confluence の OGNL・Struts） | CVE-2022-26134 ほか |
| 2022-03-31 | Spring4Shell | CVE-2022-22965 |
| 2021-12-10 | Log4Shell（難読化した形も） | CVE-2021-44228 ほか |
| 2021-10-05 | Apache 2.4.49/50 のパスの抜け道 | CVE-2021-41773/42013 |
| 2021-01-12 | Laravel Ignition | CVE-2021-3129 |
| 2018-12-10 | ThinkPHP | CVE-2018-20062 ほか |
| 2017-06-27 | 公開フォルダに残った PHPUnit | CVE-2017-9841 |
| 2014-09-24 | Shellshock | CVE-2014-6271 ほか |
| — | WordPress の xmlrpc.php の multicall で大量にパスワードを試す | — |

古い穴も入れているのは、今でも毎日大量に飛んでくるからです。どれも「普通の利用では出てこない形」だけを見ていて、普通のページ・検索・ファイル送信・JSON の送信に当たらないことを試験で確かめています。

効き方はワクチンごとに変えられます。

```yaml
vaccines:
  wp-xmlrpc-multicall: observe   # 見るだけ（Jetpack を使っている など）
  wp-upgrade-setup-config-2026: off   # WordPress を新しく設置する間だけ
```

**新しい穴が出たら**、`vaccine_dir` に YAML を置いて再起動すれば、本体を更新しなくても打てます（同じ id のものは置いた方に差し替わります）。

```yaml
# /etc/mamori/vaccines.d/2026-12-10-somecms.yaml
id: somecms-2026
name: SomeCMS の設置画面からの乗っ取り
cve: [CVE-2026-XXXXX]
published: "2026-12-10"
note: 誤検知になりうる場面があればここに書く
action: block
any:                       # どれか 1 つに当たれば止める
  - path_regex: '(?i)/somecms/install\.php'
  - methods: [POST]
    content_type: multipart/
    body_regex: '(?i)name="?evil_field'
```

### ログインの総当たり対策（マスク）
`login_paths` に書いたログインの送信先について、

- **ログイン画面（そのフォーム）を見せていない相手が、いきなりログインを送ってくる**ものを数えます。分散した総当たり（数百の IP が 1 回ずつ）はこの形になります。
- サイト全体でログインの送信が 1 分に `login_surge_per_min`（既定 60）回を超えている間は、こうした相手をすぐ止めます。画面を見てから送る本物の利用者は止めません。
- 1 つの相手から 10 分に `login_max_per_10min`（既定 10）回を超えたら止めます。

スマホアプリが API で直接ログインする場合は、その送信先を `login_paths` に入れないでください（画面を見ないため）。

### 通信の層のワクチン（カーネルの穴）

カーネルの TCP の穴のように、HTTP として読む前（カーネルの中）で起きる攻撃は、同じサーバーで動く mamori 本体では止められません。
そこで、**nftables のルールで入口（prerouting）で落とす**ワクチンを持っています（Linux で、root か CAP_NET_ADMIN が要ります）。

| 公表日 | 内容 | 落とすもの |
|---|---|---|
| 2026-11-06 | Linux カーネル IPv4 TCP の解放後使用（CVE-2026-98432） | IP オプション付きの IPv4 TCP（普通の通信は使わない） |

- mamori 専用のテーブル `inet mamori` だけを作り直します。ufw・firewalld・ほかのテーブルには触りません。
- **動いているカーネルが修正済みの版なら「不要」として入れません**（ワクチンの `fixed_in` に系統ごとの修正版を書く）。カーネルを上げて再起動すれば、回避ルールは自動で外れます。
- 管理画面から 落とす／数えるだけ／切る を選べ、落とした数も出ます。
- mamori が止まってもルールは残します（守りが途切れないように）。外すときは `mamori -config ... -net-clear`。
- ほかの何か（`nft flush ruleset` など）でテーブルが消されたら、5 分以内に入れ直します。
- nftables が使えないときは管理画面とログに出し、HTTP の守りはそのまま動きます。

新しいカーネルの穴が出たら、`vaccine_dir` に `layer: packet` のワクチンを置きます。条件（`nft:`）には英数字と記号の一部だけが使え、`;` や `{` などでほかのルールを差し込むことはできません。

```yaml
id: cve-2026-xxxxx-something
layer: packet
name: カーネルの〇〇の穴
cve: [CVE-2026-XXXXX]
published: "2026-12-10"
nft: ip protocol sctp
fixed_in:
  - kernel: '^7\.0\.0-\d+'
    min: 7.0.0-50
```

## おすすめの置き方：mamori を前の 1 台に

同じサーバーに置いても HTTP の守りは効きますが、**mamori を別のサーバーにして前に置く**と、カーネルの穴まで防げます。

```
利用者 ─443→ [前の 1 台：mamori] ─（中の網・Tailscale）→ [後ろのサーバー：nginx / Apache]
```

- mamori は利用者からの接続をそこで受け止め、後ろへは新しい接続でつなぎ直します。**攻撃者の作った通信（パケット）は後ろのカーネルに届きません。**
- 後ろのサーバーは、mamori と Tailscale からの接続だけを受けるように絞ります。**SSH を含めて全部のポート**です（どこか 1 つでも外に開いていると、そこから届きます）。
- 外にさらすのは前の 1 台だけになるので、カーネルの穴が出たときに急いで更新するのもその 1 台で済みます。前の 1 台には通信の層のワクチンを入れておきます。

後ろのサーバーの絞り方は、クラウドのファイアウォール（AWS のセキュリティグループ、さくらのパケットフィルタなど）がいちばん簡単です。サーバーの中で絞るなら、たとえば nftables で次のようにします（`203.0.113.10` は前の 1 台の IP）。

```
table inet backend_guard {
  chain input {
    type filter hook input priority 0; policy accept;
    iif lo accept
    iifname "tailscale0" accept
    ct state established,related accept
    ip saddr 203.0.113.10 accept
    meta l4proto tcp drop
  }
}
```

Docker でポートを公開しているサーバーは、公開した通信が `input` を通らない（`forward` を通る）ので、コンテナのポートを `127.0.0.1:` か Tailscale の IP だけに公開するようにしてください。

## 自分で足す決まり

怪しい URL のパターンを登録し、通すか止めるかを決められます。上から順に見て、`allow`（通す）か `block`（止める）に当たったところで決まります。

```yaml
rules:
  - id: webhook
    name: 決済の通知は通す（ほかの検査もしない）
    path: /stripe/webhook
    action: allow
  - id: admin-internal
    name: 管理画面は社内だけ
    path_prefix: /admin          # /admin と /admin/... に当たる（/admins には当たらない）
    not_cidrs: [100.64.0.0/10]
    action: block
  - id: attack-ua
    name: 攻撃に使われた表記でのログイン
    methods: [POST]
    path: /admins/login
    ua_regex: 'Chrome/130\.0\.0\.0'
    action: block
  - id: export-watch
    name: 書き出しは記録だけ
    path_prefix: /export
    action: observe              # 止めずに記録（score: で点数を足すこともできる）
```

使える条件：`hosts`・`methods`・`path`（完全一致）・`path_prefix`・`path_regex`・`raw_regex`（届いたままの URI）・`query_regex`・`ua_regex`・`headers`（名前→正規表現、"" はあるだけ）・`any_header_regex`・`content_type`・`body_regex`（本文の先頭 `body_scan_kb` まで）・`cidrs`・`not_cidrs`。書いた条件はすべて満たす必要があり、`any:` に並べるとどれか 1 つで当たります。

`allow` は「その場所は mamori の検査をしない」という意味です。外部サービスからの通知（Webhook）など、ブラウザでない相手が来る場所に使います。

## そのほかの守り
- **知らない Host は 421 で断ります**（Host ヘッダーを使う攻撃への対策）。
- 外から届いた `X-Forwarded-For`・`X-Real-IP`・`X-Original-URL` などは捨て、本当の接続元を付け直して後ろに渡します。
- 応答から `Server`・`X-Powered-By` を消し、`X-Content-Type-Options`・`Referrer-Policy`・HSTS を付けます（後ろのサーバーが付けていればそのまま）。
- ヘッダーの読み取りに時間制限、ヘッダーの大きさと本文の大きさに上限。

## 動かし方

```sh
go build -o mamori ./cmd/mamori
./mamori -config mamori.yaml -check   # 設定の検査
./mamori -config mamori.yaml
```

設定例は `mamori.example.yaml` にあります。

**最初は必ず `mode: observe`（見るだけ）で動かしてください。** 止めずに「止めるはずだった」と記録だけします。管理画面（既定 `127.0.0.1:9900`）で誤検知が無いことを確かめてから、`enforce` に切り替えます。

- 管理画面：`/`（日本語の状況）・`/stats`（JSON）・`/health`（監視用）。Tailscale か 127.0.0.1 だけで待ち受けてください。
- 記録：`log_path` に JSON Lines で書きます（点数がついたものだけ）。
- 止めた画面には番号が出ます。利用者から番号を聞けば、記録の `id` で理由が分かります。
- 監視や社内からのアクセスは `allow_cidrs` に入れると数えません（既定で 127.0.0.1 と Tailscale の範囲）。

## 管理画面で切り替える

管理画面（既定 `http://127.0.0.1:9900/`）で、次のものをボタン 1 つで切り替えられます。押した行だけが変わり、ページ全体は読み込み直しません。

- **動作**：見るだけ（止めずに記録）／止める
- **マスク**：ブラウザの見た目の検査・回遊の検査・探りと攻撃の書き方・ログインの総当たり対策・セキュリティ用ヘッダー・知らない Host を断る、をそれぞれ入／切
- **ワクチン**：1 本ずつ 止める／見るだけ／切る
- **自分で足した決まり**：設定ファイルの効き方／見るだけ／切る（条件そのものは設定ファイルで直す）

画面で変えたものは `state_path`（既定は設定ファイルの隣の `mamori-state.json`）に保存し、再起動しても戻りません。設定ファイル（人が書くもの）は書き換えません。設定ファイルと違う状態になっている行には「画面で変更」と出ます。`state_path: "-"` にすると保存しません。

切っている守りも、相手に見せたリンクなどの記録は続けるので、入れ直したときにすぐ正しく効きます。

**管理画面にはパスワードを付けてください。** `echo 'パスワード' | mamori -hash-password` で bcrypt を作り、設定ファイルの `admin_password_hash` に書きます（12 文字以上）。ログインは 12 時間有効で、15 分に 5 回まちがえるとしばらく受け付けません。`/health`（監視用）はログインなしで見えます。
パスワードを設定していないときは、同じ機械（127.0.0.1）からしか開けません。mamori を Docker で動かすと、同じ網のほかのコンテナ（WordPress の PHP など）からも管理画面に届くので、パスワードは必須です（PHP が乗っ取られたとき、守りを切られないように）。

そのうえで、管理画面は Tailscale か 127.0.0.1 だけで待ち受けてください。そのうえで、管理する人のブラウザを踏み台にした書き換えを防ぐため、Host が IP アドレスか localhost でないと開けず（DNS リバインディング対策）、書き換えには画面に埋め込んだ合言葉と JSON の送信が必要です（ほかのサイトのフォームからは送れない）。

## 今の制限・これから
- 証明書は手で置いたファイルを読みます（certbot の webroot を使う場合、HTTP の `/.well-known/acme-challenge/` は後ろへ通します）。自動取得はこれから。
- 後ろのサーバーには `Accept-Encoding: gzip` だけを渡します（リンクを読むため）。Brotli を使っている場合も gzip になります。
- 相手ごとの点数・見せたリンクはメモリだけです（再起動で忘れます。管理画面で切り替えた設定は保存します）。
- これから：軽い確認画面（止める代わりに JavaScript で人か確かめる）、複数台での締め出しの共有、`X-Forwarded-For` を信じてよい前段（CDN）の設定。

## ライセンス
Apache License 2.0（予定）

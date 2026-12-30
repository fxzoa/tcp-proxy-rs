# tcp-proxy-rs

Rust（`tokio` のみ）で実装した軽量 L4 TCP フォワードプロキシです。

## 主な機能

- 固定宛先 TCP フォワード（`HOST:PORT` → `TARGET_HOST:TARGET_PORT`）
- 複数転送ルール（`RULES=listen1=target1,listen2=target2`）
- TLS SNI パススルー（`SNI_ROUTES` / `SNI_DEFAULT_TARGET`、TLS 終端せず先頭 `ClientHello` の SNI で振分、ワイルドカード `*.example.com` 対応）
- 双方向中継（TCP 半クローズ伝搬、共有アイドルタイムアウト、同時接続数上限）
- SSRF ガード（プライベート・ループバック・IMDS・NAT64・IPv4-mapped IPv6 等を遮断、`ALLOW_PRIVATE_DESTINATIONS=true` で解除可）
- 送信元 IP / CIDR 許可リスト（`ALLOWED_CLIENT_IPS`）
- 軽量 HTTP ヘルスチェックエンドポイント（`HEALTH_PORT` 指定時、`GET /health`）
- `.env` 自動読込、起動時の厳格設定検証、ログ注入対策
- グレースフルシャットダウン（`SIGTERM` / `SIGINT`、既存接続のドレイン待機）

## ビルド・テスト

```bash
cargo test
cargo clippy --all-targets -- -D warnings
cargo build --release
```

## 環境変数一覧

| 変数名 | 既定値 | 説明 |
|:--|:--|:--|
| `HOST` | `0.0.0.0` | 単一フォワード / SNI パススルーのバインドアドレス |
| `PORT` | `8080` | 単一フォワード / SNI パススルーの待受ポート |
| `TARGET_HOST` | なし | 単一フォワードの宛先ホスト |
| `TARGET_PORT` | なし | 単一フォワードの宛先ポート |
| `RULES` | なし | 複数転送ルール（`host:port=target:port` をカンマ区切り） |
| `SNI_ROUTES` | なし | TLS SNI ルート（`hostname=target:port` をカンマ区切り） |
| `SNI_DEFAULT_TARGET` | なし | SNI 未一致 / 非 TLS 時のデフォルト転送先（`host:port`） |
| `OUTBOUND_TIMEOUT_MS` | `30000` | 宛先接続・DNS 解決タイムアウト（0 で無効） |
| `IDLE_TIMEOUT_MS` | `120000` | 双方向アイドルタイムアウト（0 で無効） |
| `MAX_CONNECTIONS` | `2048` | 最大同時接続数（0 で無制限） |
| `SHUTDOWN_TIMEOUT_MS` | `25000` | グレースフルシャットダウン待機上限（ms） |
| `ALLOW_PRIVATE_DESTINATIONS` | `false` | `true` でプライベート宛先への転送を許可 |
| `ALLOWED_CLIENT_IPS` | なし | 許可する送信元 IP / CIDR（カンマ区切り） |
| `HEALTH_PORT` | `0`（無効） | 軽量 HTTP ヘルスチェック待受ポート |
| `LOG_LEVEL` | `info` | `debug` / `info` / `warn` / `error` / `silent` |

## 起動例

```bash
# 単一固定フォワード
TARGET_HOST=example.com TARGET_PORT=443 PORT=8443 ./target/release/tcp-proxy-rs

# 複数ルール + ヘルスチェック
RULES="0.0.0.0:9001=example.com:443,0.0.0.0:9002=1.1.1.1:80" HEALTH_PORT=8081 ./target/release/tcp-proxy-rs

# TLS SNI パススルー
SNI_ROUTES="app.example.com=10.0.0.10:443,*.api.example.com=10.0.0.20:443" \
  ALLOW_PRIVATE_DESTINATIONS=true PORT=8443 ./target/release/tcp-proxy-rs
```

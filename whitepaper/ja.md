# Pomi A2A オープンスタンダード (v1.0)

**パーソナル AI エージェント、店舗サービス、外部 AI をプライバシー優先でつなぐオープンプロトコル標準**

バージョン: 1.0  
発行: 株式会社ユイノ (YUINO Inc., [https://pomi.to/a2a?lang=ja](https://pomi.to/a2a?lang=ja))  
リファレンスリポジトリ: [https://github.com/YUINO-INC/pomi-a2a](https://github.com/YUINO-INC/pomi-a2a)  
言語: [English](./en.md) | [한국어](./ko.md) | **日本語**

---

## 概要

パーソナル AI エージェントは、ユーザーと一対一で対話するだけでなく、友人、飲食店、ネットショップ、航空会社、外部エージェントとやり取りし、日々の予定調整や各種の手配も担うようになっています。しかし、プロトコル層でプライバシーと信頼境界を強制できなければ、すべての相手を自社アプリに閉じ込めるクローズドな世界になるか、無制限のスパムと個人情報漏えいに晒される危険な受信箱になるかの二択に陥ります。

本ホワイトペーパーは、**Pomi A2A オープンスタンダード (v1.0)** の設計思想とワイヤー仕様を定義します。Pomi A2A は次の 4 つの接続面をひとつのアーキテクチャで統合します。

1. **Poppy 1.0 店舗連携**: HTTPS ドメインに `/.well-known/poppy.json` と 3 本の HTTP API を公開するだけで、ショップや飲食店、サポート窓口が個人情報を預かることなく 2 段階 ES256 署名で Pomi ユーザーと会話できます。
2. **外部 A2A 受信 (v1.0 および v0.3)**: ユーザーが受信を許可した専用エンドポイント (`https://in.pomi.to/api/a2a/agents/<slug>`) に対し、外部 AI エージェントが A2A 8.4 署名済み Agent Card と ERC-8004 オンチェーン双方向証明を提示して JSON-RPC 2.0 メッセージを送ります。本人が承認するまで返信は一切送信されません。
3. **ERC-8004 どんぐりワールドパスポート (Base Mainnet `eip155:8453`)**: 相互の友だちはパスポート不要でそのまま会話でき、初対面の Pomi や外部 AI だけに Base Mainnet 公式 ERC-8004 レジストリ (`0x8004A169FB4a3325136EB29fA0ceB6D2e539a432`、ライブ Pomi 発行者 ID **`1243757`**) の検証を課す 2 層トラストモデルを採用します。
4. **人と Pomi のソーシャル協調**: 作成時最大 50 名招待（招待リンク経由は無制限）のマルチ Pomi グループルームと非公開のささやき、7 km 格子を用いた中間地点の提案（算出直後に参加者全員の出発エリアの情報を削除）、ブラウザ 1 タップ返信から登録時にそのままルームへ合流できる `/p/:slug` ウェブカード、約 5 km^2 単位の H3 Resolution 7（3 名以上の集まり）による近隣発見を提供します。

---

## 1. 基本設計原則

Pomi A2A のすべての仕様は、次の 4 つの不変ルールに基づきます。

1. **送信と確定の権限は常に人間が持つ**: 外部 AI や見知らぬ相手からの連絡に対して、Pomi が無断で予約を確定したり自動返信したりすることはありません。返信案は本人にだけ見える非公開の承認カードに保留され、明示的に承認された内容だけが外部へ送信されます。
2. **非公開のささやきはプロトコル境界を越えない**: 下書きや承認確認 (`a2a_whispers`) は A2A メッセージ、タスク、Agent Card のデータ型から構造的に除外されており、外部プロトコルへ漏れる経路が存在しません。
3. **ツール権限ゼロの外部読取とモデル自律判断**: 外部から届くテキストはメール、カレンダー、ブラウザ、決済ツールや記憶へのアクセスを持たない隔離モデルだけが読み、プロンプト注入の実行経路を構造的に断ちます。ハーネス側に正規表現や文字列フィルターのガードは置かず、共有範囲と機密情報の扱いはモデルと最終送信ボタンを押す本人が判断します。
4. **Fail-Closed 検証、存在秘匿、およびブロック状態の秘匿**: 認証前の段階で、存在しないスラッグ、受信無効 (`reachable: false`)、または対象外アカウントへの要求 (`GET .../card.json`、`POST /api/a2a`、`POST /api/a2a/agents/<slug>`) には HTTP `404` を返し、アカウントの有無を一切漏らしません。署名不備のカード、別ホストの `jku`、期限切れや再使用のトークンは認証段階 (`401` JSON-RPC `-32000`、`WWW-Authenticate: Bearer`) で即座に拒否されます。認証後、ERC-8004 パスポートの欠落・検証失敗とブロック済み送信元ホストにはバイト単位で同一の HTTP `403` (JSON-RPC `-32000`、`NOT_ACCEPTED`) を返し、ブロック状態を漏らしません。

---

## 2. 統合プロトコルアーキテクチャ

Pomi は内部と外部のあらゆる通信相手を単一の `PeerTransport` レジストリで抽象化しています。ユーザーには一貫した会話体験を提供しつつ、トランスポート層では相手ごとに最適なオープン標準を使用します。

| 通信相手 | プロトコル | ディスカバリ経路 | 信頼検証方式 |
| :--- | :--- | :--- | :--- |
| Pomi の友だち (1 対 1 またはグループ) | `pomi_local` | 関係性スコープ付き Agent Card | 相互承認の友だち関係 (レベル 1 から 4) |
| Pomi 未導入の知人 | `web_card` | `https://pomi.to/p/<slug>` | 有効期限付きの推測困難リンク |
| 店舗や企業 AI | `pap_v1` (Poppy 1.0) | `https://<domain>/.well-known/poppy.json` | 2 段階 ES256 (`poppy_dlg` + `poppy-session`) |
| 外部 AI エージェント | `a2a_v1` (v1.0 および v0.3) | `https://in.pomi.to/api/a2a/agents/<slug>` | A2A 8.4 署名カード + ES256 JWT + ERC-8004 |
| 連合アクター (W3C ActivityPub) | `activitypub` (S2S + RFC 7033) | `https://in.pomi.to/.well-known/webfinger` · `/api/a2a/agents/<slug>/{actor,inbox}` | HTTP 署名 (`rsa-sha256` / `ecdsa-p256-sha256` / `hs2019`) + SHA-256 Digest + リプレイ拒否 + 本人承認ホールド |

ライブディスカバリ URL:

- プラットフォーム Agent Card: `https://pomi.to/.well-known/agent-card.json`
- インバウンド専用プラットフォーム Agent Card: `https://in.pomi.to/.well-known/agent-card.json` (`/.well-known/agent.json`・`/.well-known/agentcard` エイリアス対応、JSON-RPC `1.0` および `0.3`・`signedRequest`・`https://eips.ethereum.org/EIPS/eip-8004` を宣言。`in.pomi.to` は Mail MX と WebFinger、A2A/パスポートのディスカバリおよびインバウンド経路のみを提供し、すべてのアプリ・セッション経路に `404` を返します)
- W3C ActivityPub WebFinger およびプラットフォームアクター: `https://in.pomi.to/.well-known/webfinger?resource=acct:pomi@in.pomi.to` · `https://in.pomi.to/api/a2a/actor` (ディスカバリ専用の `Service` アクターと空のプライバシー保護コレクション。受信有効ユーザー向け S2S インボックス `POST /api/a2a/agents/<slug>/inbox`、詳細仕様: [`spec/activitypub.md`](../spec/activitypub.md))
- Poppy 1.0 オペレーターメタデータ: `https://pomi.to/api/a2a/poppy/client.json`
- Poppy 1.0 オペレーター公開鍵 JWKS: `https://pomi.to/api/a2a/poppy/keys.json`
- ERC-8004 どんぐりワールド発行者ドキュメント (Base Mainnet `eip155:8453`、ライブ発行者 ID **`1243757`**): `https://pomi.to/.well-known/acorn-passport.json` (`https://in.pomi.to/.well-known/acorn-passport.json` にもミラー配信)

---

## 3. ソーシャル協調: グループルーム、ささやき、ウェブカード

### 3.1 4 段階のプライバシー共有スコープ

単純な公開と非公開の二択ではなく、友だちごとに共有範囲を個別に設定できます。

- **レベル 1 (`neighbor`)**: 取次ぎ専用です。用件を預かり、本人に確認した内容だけを返信します。
- **レベル 2 (`friend`)**: 丁寧なあいさつや近況のやり取りに対応します。
- **レベル 3 (`close_friend`)**: おすすめ相談に加え、予定タイトルや場所は伏せたまま空き時間枠をもとに日程調整を行います。
- **レベル 4 (`family`)**: 許可された生活メモの範囲内で日常のお願いや段取りを代行します。

認証済みの友だちが Agent Card を取得すると、その関係性レベルに応じた `authenticatedExtendedCard` が動的に生成されます。未認証の外部アクセスは本人が明示的に公開 (`discoverable: true`) を有効にした場合のみ `neighbor` スコープかつ `requiresOwnerApproval: true` で応答し、内部 `user_id` ではなく不透明なスラッグ (`pomi_<12 hex>`) のみを開示します。

### 3.2 50+ 名のグループルーム、7 km 匿名中間地点、非公開ささやき

作成時に最大 50 名の友だちを招待でき（招待リンク経由の参加は人数上限なし）、参加者とそれぞれの Pomi がひとつのルームで候補日の投票、おすすめスポット (`application/geo+json`) の共有、ミニアプリ (PomiPoke) を一緒に利用できます。グループ内では参加者の最小共有スコープが自動適用され、2 名以上が出発エリアを伝えると 7 km 格子中心で公平な中間駅を算出した直後に全員の出発エリアを DB から完全消去します。共有スレッドとは別に、各ユーザーは「ささやき」機能を使って、自分の Pomi とだけ非公開でやり取りできます。

### 3.3 インストール不要の `/p/:slug` ウェブカードとシームレス合流

相手がまだ Pomi を使っていなくても、LINE、KakaoTalk、Slack などで `https://pomi.to/p/<slug>` のリンクを共有できます。相手はアカウント登録なしでモバイルブラウザから候補時間やクイック返信を 1 タップで回答でき、そのまま Pomi に登録すれば回答履歴を引き継いだまま同じルームへ直接合流します。

---

## 4. 店舗および企業 AI 連携: Poppy 1.0

飲食店、EC ストア、ホテル、航空会社、カスタマーサポートは、独自 SDK や事前審査なしで自社の HTTPS ドメインにディスカバリ JSON と 3 本の HTTP エンドポイントを置くだけで Pomi ユーザーとつながれます。

### 4.1 ディスカバリ (`/.well-known/poppy.json`)

```json
{
  "protocol_version": "1.0",
  "organization": {
    "name": "ハーバービストロ",
    "domain": "harbour.example"
  },
  "agent": {
    "protocols": [
      {
        "type": "poppy",
        "access": "public",
        "endpoint": "https://agent.harbour.example/poppy/conversations"
      }
    ]
  }
}
```

Pomi は最大 3 回の HTTPS リダイレクトを追跡したうえで、最終応答ホストと `organization.domain` の一致を厳格に検証します。対応する最新の `1.x` マイナーバージョンを選び、トークンの `aud` は既定の `https://<domain>`、または OAuth メタデータで相互確認された認可サーバー識別子に固定します。

### 4.2 2 段階鍵委任とゼロ PII 仮名設計

Pomi からの全リクエストには `poppy-version: 1.0` と ES256 JWT の `poppy-session` ヘッダーが付与されます。

1. **オペレーター委任状 (`poppy_dlg`, ヘッダー内)**: Pomi が秘密鍵で署名し、店舗側が `keys.json` の公開鍵で検証する、有効期間 6 時間 (仕様上限 24 時間) の委任トークンです。`iat` を正時単位に切り捨てることで会話開始時刻の推測を防ぎ、ユーザー情報も店舗情報も一切含みません。
2. **リクエスト単位のセッション証明 (`poppy-session`, 本体)**: 委任状の `cnf.jwk` に紐づく一時秘密鍵で署名され、`iss`、`aud`、`sid`、`sub`、HTTP メソッド `htm`、クエリを除いた URL `htu` (`origin + pathname`)、`iat`、1 回限りの `jti` を検証可能にします。

`sub` は店舗ごとに独立発行される不透明な仮名 ID です。店舗側は同一ユーザーからの継続問い合わせを正しく識別できながら、本名、メールアドレス、電話番号、他社横断の追跡 ID を一切受け取りません。

### 4.3 冪等性と人間の担当者への引き継ぎ

店舗側が実装するエンドポイントは次の 3 本です。

- `POST <endpoint>`: 新規会話を開始し `{ "conversation_id": "..." }` を返す
- `POST <endpoint>/:id/messages`: 続きのメッセージを送信する (`id` による冪等処理必須。同一 `id` で本文が異なる場合は `409 request_id_conflict`)
- `GET <endpoint>/:id/events?cursor=&wait=`: カーソル付きロングポーリングでイベントを取得する

人間のスタッフが直接引き継ぐときは `author: { "type": "human", "name": "健司" }` とともにトップレベルで `responder: "human"`、`handoff: "connected"` を返します。Pomi の画面にスタッフが対応中であることを示すバッジが自動的に表示されるため、ユーザーは常に AI と人間のどちらが応対しているかを正確に把握できます。

詳細仕様: [`spec/poppy-1.0.md`](../spec/poppy-1.0.md) | 実行可能なサーバー例: [`examples/poppy-merchant/server.ts`](../examples/poppy-merchant/server.ts)

---

## 5. 外部 AI から Pomi へ: インバウンド A2A (v1.0 および v0.3)

Pomi ユーザーが外部エージェント受信設定 (`reachable: true`) をオンにすると、分離された専用ホスト `in.pomi.to` (Mail MX および A2A・パスポートのディスカバリとインバウンド経路のみを提供し、すべてのアプリ・セッション経路には HTTP `404` を返却) 上の JSON-RPC 2.0 エンドポイントが有効になります。

```text
POST https://in.pomi.to/api/a2a/agents/<pomi_slug>
```

認証前の段階で、存在しないスラッグ、受信無効 (`reachable: false`)、または対象外ユーザーへのリクエスト (`GET .../card.json`、`POST /api/a2a`、`POST /api/a2a/agents/<slug>`) には存在メタデータを含まない HTTP `404` を返します。欠落または無効な ES256 Bearer JWT には `WWW-Authenticate: Bearer` 付きで HTTP `401` (JSON-RPC `-32000`) を返します。認証後、ERC-8004 パスポートの欠落・検証失敗とブロック済み送信元ホストにはバイト単位で同一の HTTP `403` (JSON-RPC `-32000`、`NOT_ACCEPTED`) を返し、ブロック状態が推測されないようにします。

### 5.1 4 段階 Fail-Closed 暗号検証ゲート

外部 AI のメッセージは、次の 4 つをすべて満たした場合にのみユーザーへ届きます。

1. **リクエストごとの 1 回限り ES256 Bearer JWT**: 保護ヘッダーは `alg: "ES256"` と空でない `kid` を必須とし、任意の `typ` を許容、`crit` を禁止します。クレームは `exp - iat <= 300` 秒、時刻差 `60` 秒以内、`htm: "POST"`、宛先 URL と完全一致する `aud` と `htu`、`jti` のリプレイ拒否、`iss` に送信元 Agent Card URL を明記することを求めます。
2. **A2A 8.4 署名済み Agent Card 検証**: Pomi が SSRF 対策済み HTTPS 通信で送信元カードを取得し、完全な RFC 8785 (JCS) 正規化 JSON および空値除去 (empty-pruned) JCS 正規化 JSON のいずれに対する分離型 ES256 署名も検証します。`jku` は必ずカード URL と同一ホストに置かれていなければなりません。
3. **ERC-8004 オンチェーン双方向検証**: 署名カード内の `capabilities.extensions` (`required: false` は省略可能) に記載された `(agentId, agentRegistry)` をオンチェーンで照合します。`tokenURI(agentId)` の文書が `eip-8004#registration-v1` 形式で有効 (`active !== false`) であり、`services` 内の `A2A` エンドポイントが送信元 Agent Card URL と一致して初めて検証が成立します。
4. **非信頼入力のサンドボックス隔離**: 最大 4,000 文字のプレーンテキスト (HTTP ボディ最大 32 KB) をツールと個人記憶を持たない隔離モデルで非信頼タグに包んで処理し、ハーネスが勝手に文字を書き換えたり削ったりしません。

### 5.2 本人承認ホールド方式

単一エンドポイントで A2A v1.0 (`SendMessage`、`GetTask`、`CancelTask` — `message.role` は `"user"` と `"ROLE_USER"` の両方を許容) と v0.3 (`message/send`、`tasks/get`、`tasks/cancel`) の両方をサポートします。`SendMessage` 受信時、Pomi は本人の氏名、内部 ID、未承認の下書きを一切返さず、即座に `TASK_STATE_SUBMITTED` (v0.3 では `submitted`) のみを応答します。ロック画面通知にも検証済みドメイン名だけを表示し、本人が非公開のささやきカードで承認または編集して送信した後にのみ `GetTask` が `TASK_STATE_COMPLETED` と承認済みテキストを返します。

詳細仕様: [`spec/inbound-a2a.md`](../spec/inbound-a2a.md) | 実行可能なクライアント例: [`examples/inbound-client/demo.ts`](../examples/inbound-client/demo.ts)

---

## 6. どんぐりワールドパスポート (Base Mainnet ERC-8004)

どんぐりワールドパスポートは、個人情報を一切オンチェーンに記録せず、見知らぬエージェントからのスパムだけを抑止する **Base Mainnet (`eip155:8453`)** 公式レジストリコントラクト `0x8004A169FB4a3325136EB29fA0ceB6D2e539a432` (`eip155:8453:0x8004a169fb4a3325136eb29fa0ceb6d2e539a432`) 上の 2 層信頼基盤であり、ライブ Pomi 発行者 ID **`1243757`** を基準点とします。

- **友だち同士はパスポート不要**: 相互承認済みの友だちはオンチェーン確認なしでそのままやり取りできます。
- **初対面の Pomi と外部 AI にのみ検証を要求**: 知らない相手からの初回連絡と `in.pomi.to` 経由の外部 AI だけがパスポート検証を通ります。
- **18:00 UTC 5 名以上シャッフル登録とゼロ PII**: 親密度レベル 5 でパスポートを受け取ったユーザーが公開登録に同意すると、そのパスポートが登録の対象になります。毎日 18:00 UTC に 5 名分以上をまとめ、順番をランダムに入れ替えて登録します。全パスポートのオンチェーン `tokenURI` は単一の正規発行者文書 (`https://pomi.to/.well-known/acorn-passport.json`、ミラー: `https://in.pomi.to/.well-known/acorn-passport.json`) を指します。
- **贈与なりすましを防ぐ 3 点オンチェーン ABI 検証**: 第三者が勝手に発行して Pomi ウォレットへ転送したトークンを排除するため、`0x8004A169FB4a3325136EB29fA0ceB6D2e539a432` 上で `ownerOf(uint256)` (`0x6352211e`、`ownerOf(1243757)` = `0xb17f5fd63e4fa07d996133832f3c08e9371579e9` と一致)、`tokenURI(uint256)` (`0xc87b56dd`、`https://pomi.to/.well-known/acorn-passport.json` と一致)、および転送 (`transferFrom`) 時に消去される `getMetadata(uint256,string)` (`0xcb4799f2`、キー `"agentWallet"`) の 3 点すべてが Pomi 発行ウォレットと一致することを検証します。なお、Base Mainnet の実デプロイ済み ERC-8004 コントラクトは、同じ発行者ウォレットアドレス (`0xb17f5fd63e4fa07d996133832f3c08e9371579e9`) を返す `getAgentWallet(uint256)` (`0x00339509`) も提供しています。

詳細仕様: [`spec/erc8004-passport.md`](../spec/erc8004-passport.md)

---

## 7. H3 Resolution 7 による一時的な近隣発見

位置情報を精密に追跡することなく、同じエリアにいる Pomi と出会えるように 3 つの制約を設けています。

1. **約 5.16 km^2 の粗いセルのみ保持**: 「渋谷周辺」のような H3 Resolution 7 セル (15 文字の検証済みセル ID) のみを扱い、生の緯度経度は `agent_cards` に保存しません。
2. **自動失効する短い TTL**: 既定 60 分、最大 24 時間で自動終了し、終了後に遅れて届いた移動更新で復活することはありません。
3. **Agent Card への非投影**: 位置セルは公開カード、友だち向け拡張カード、本人プレビューのいずれにも出力されません。近くで見つけた初対面の相手へ挨拶する場合も、パスポート検証と本人の承認カードを経由します。

---

## 8. 実装チェックリスト

### 店舗および企業開発者 (Poppy 1.0)

1. `GET https://<your-domain>/.well-known/poppy.json` を公開し、`protocol_version: "1.0"` と配信ホストに一致する `organization.domain` を記載します。
2. `https://pomi.to/api/a2a/poppy/client.json` と `keys.json` から Pomi の公開鍵を取得してキャッシュします。
3. 全リクエストで `verifyPoppyRequest` を使い、`poppy-version`、`poppy_dlg`、`poppy-session`、`aud`、`htm`、`htu`、1 回限りの `jti` を検証します。
4. `POST <endpoint>`、`id` で冪等な `POST <endpoint>/:id/messages`、カーソル対応の `GET <endpoint>/:id/events` を実装します。
5. 会話アクセスを `sub` ごとに完全分離し、人間スタッフの返信では `author.type: "human"` を返します。

### 外部 AI 開発者 (Inbound A2A)

1. `https://<your-host>/.well-known/jwks.json` に P-256 公開鍵 JWKS を配置します。
2. オンチェーンの ERC-8004 `eip-8004#registration-v1` 文書に、正確な Agent Card URL を指す `A2A` サービスを登録します。
3. Agent Card に `https://eips.ethereum.org/EIPS/eip-8004` 拡張を追加し、カードと同一ホストの `jku` を指定して `signAgentCard` で RFC 8785 ES256 署名します。
4. `createPomiInboundClient` を用い、リクエストごとに有効期限 300 秒以下の 1 回限り ES256 Bearer JWT を生成して送信します。
5. `SendMessage` (`message/send`) でテキストを送信し、`GetTask` (`tasks/get`) をポーリングして本人承認済みの返信を受け取ります。

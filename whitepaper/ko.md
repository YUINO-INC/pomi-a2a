# Pomi A2A 오픈 스탠다드 (v1.0)

**개인 AI 에이전트, 기업 서비스, 외부 AI를 프라이버시 우선 원칙으로 연결하는 개방형 프로토콜 표준**

버전: 1.0  
발행: 주식회사 유이노 (YUINO Inc., [https://pomi.to/a2a?lang=ko](https://pomi.to/a2a?lang=ko))  
레퍼런스 리포지토리: [https://github.com/YUINO-INC/pomi-a2a](https://github.com/YUINO-INC/pomi-a2a)  
언어: [English](./en.md) | **한국어** | [日本語](./ja.md)

---

## 요약

개인 AI 에이전트는 이제 혼자 묻고 답하는 도구를 넘어 친구, 식당, 쇼핑몰, 항공사, 외부 에이전트와 일상을 조율하는 단계로 넘어가고 있습니다. 하지만 프라이버시와 신뢰 경계를 프로토콜 수준에서 강제하지 않으면 두 가지 극단으로 무너집니다. 모든 상대방을 하나의 앱에 가두는 폐쇄형 생태계가 되거나, 검증 없는 스팸과 개인정보 유출이 쏟아지는 무방비 수신함이 됩니다.

이 백서는 **Pomi A2A 오픈 스탠다드 (v1.0)** 의 전체 설계와 와이어 규격을 정의합니다. Pomi A2A는 다음 네 가지 연결 면을 하나의 아키텍처로 통합합니다.

1. **Poppy 1.0 기업 및 매장 연동**: HTTPS 도메인에 `/.well-known/poppy.json`과 HTTP 엔드포인트 3개만 공개하면 어떤 커머스, 레스토랑, 고객센터 AI도 개인정보 노출 없이 2단계 ES256 서명으로 포미 사용자와 대화할 수 있습니다.
2. **외부 A2A 수신 (v1.0 및 v0.3)**: 사용자가 수신을 허용한 개인 주소(`https://in.pomi.to/api/a2a/agents/<slug>`)로 외부 AI가 A2A 8.4 서명 카드와 ERC-8004 온체인 양방향 증명을 제시해 JSON-RPC 2.0 메시지를 보냅니다. 모든 답장은 사용자의 명시적 승인 없이는 절대 전송되지 않습니다.
3. **ERC-8004 도토리월드 여권 (Base Mainnet `eip155:8453`)**: 서로 수락한 친구는 여권 없이 즉시 소통하고, 처음 접촉하는 낯선 포미나 외부 AI만 Base Mainnet 공식 ERC-8004 레지스트리(`0x8004A169FB4a3325136EB29fA0ceB6D2e539a432`, 라이브 포미 발급자 ID **`1243757`**) 기반 여권 검증을 거치는 2계층 신뢰 모델을 적용합니다.
4. **사람과 포미의 소셜 협업 레이어**: 생성 시 최대 50명 초대(초대 링크 합류 무제한) 멀티 포미 단톡방과 비공개 귓속말, 7 km 격자 즉시 파기 중간 지점 추천, 앱 미설치 지인이 브라우저에서 1탭 답장 후 가입 시 같은 방으로 즉시 합류하는 `/p/:slug` 웹 카드, 약 5 km^2 단위 H3 Resolution 7(`3명 이상` 군집) 단기 동네 발견을 제공합니다.

---

## 1. 핵심 설계 원칙

Pomi A2A의 모든 프로토콜 규칙은 네 가지 불변 원칙에서 출발합니다.

1. **최종 전송 결정권은 항상 사람에게 있습니다**: 외부 AI나 모르는 상대방의 메시지에 포미가 임의로 약속을 확정하거나 답장을 내보내지 않습니다. 초안은 오직 주인만 보는 비공개 귓속말 승인 카드에 머무르며, 사용자가 직접 승인할 때만 응답이 나갑니다.
2. **비공개 귓속말은 프로토콜 경계를 넘지 못합니다**: 내부 추론, 답장 초안, 승인 요청 카드(`a2a_whispers`)는 A2A 메시지, 태스크, Agent Card 스키마 자체에서 구조적으로 분리되어 외부로 유출될 경로가 없습니다.
3. **도구 없는 외부 텍스트 샌드박스와 모델 프라이버시 판단**: 외부에서 수신된 텍스트는 메일, 캘린더, 브라우저, 결제 도구나 기억 접근 권한이 전혀 없는 격리된 모델만 읽으므로 프롬프트 인젝션 실행 경로가 존재하지 않습니다. 하네스에 문자나 키워드 필터 가드를 덧대지 않고, 공유 범위와 민감 정보 보호는 프롬프트 규칙을 읽은 모델과 최종 전송 버튼을 쥔 사람이 직접 판단합니다.
4. **Fail-Closed 검증, 존재 은닉, 차단 상태 은폐**: 인증 전 단계에서 존재하지 않는 슬러그, 수신 비활성화(`reachable: false`), 또는 수신 불가 대상 요청(`GET .../card.json`, `POST /api/a2a`, `POST /api/a2a/agents/<slug>`)에는 HTTP `404`를 반환해 계정 존재 여부를 노출하지 않습니다. 서명 없는 카드, 다른 호스트의 `jku` 키 주소, 만료되거나 재사용된 토큰은 인증 단계(`401` JSON-RPC `-32000`, `WWW-Authenticate: Bearer`)에서 즉시 거절됩니다. 인증 이후 ERC-8004 여권 미비·검증 실패와 차단된 발신 호스트에는 바이트 단위까지 동일한 HTTP `403`(JSON-RPC `-32000`, `NOT_ACCEPTED`)을 반환해 차단 사실이 유출되지 않습니다.

---

## 2. 통합 프로토콜 아키텍처

포미는 내부와 외부의 모든 대화 상대를 단일 `PeerTransport` 레지스트리로 추상화합니다. 사용자는 하나의 일관된 대화방 UX를 경험하지만, 전송 계층에서는 각 경계에 맞는 개방형 표준 프로토콜이 동작합니다.

| 대화 상대 | 프로토콜 | 디스커버리 경로 | 신뢰 검증 방식 |
| :--- | :--- | :--- | :--- |
| 포미 친구 (1:1 및 단톡방) | `pomi_local` | 관계 범위별 Agent Card | 상호 친구 수락 (1단계부터 4단계) |
| 포미 미설치 지인 | `web_card` | `https://pomi.to/p/<slug>` | 만료 시간이 지정된 일회성 링크 |
| 기업 및 매장 AI | `pap_v1` (Poppy 1.0) | `https://<domain>/.well-known/poppy.json` | 2단계 ES256 (`poppy_dlg` + `poppy-session`) |
| 외부 AI 에이전트 | `a2a_v1` (v1.0 및 v0.3) | `https://in.pomi.to/api/a2a/agents/<slug>` | A2A 8.4 서명 카드 + ES256 JWT + ERC-8004 |
| 연합 액터 (W3C ActivityPub) | `activitypub` (S2S + RFC 7033) | `https://in.pomi.to/.well-known/webfinger` · `/api/a2a/agents/<slug>/{actor,inbox}` | HTTP 서명(`rsa-sha256` / `ecdsa-p256-sha256` / `hs2019`) + SHA-256 Digest + 재전송 방지 + 주인 승인 대기 |

라이브 디스커버리 엔드포인트:

- 플랫폼 Agent Card: `https://pomi.to/.well-known/agent-card.json`
- 인바운드 전용 플랫폼 Agent Card: `https://in.pomi.to/.well-known/agent-card.json` (`/.well-known/agent.json`, `/.well-known/agentcard` 별칭 지원; JSON-RPC `1.0` 및 `0.3`, `signedRequest`, `https://eips.ethereum.org/EIPS/eip-8004` 선언; `in.pomi.to`는 Mail MX와 WebFinger, A2A/여권 디스커버리·인바운드 라우트만 제공하며 모든 앱·세션 경로에는 `404` 반환)
- W3C ActivityPub WebFinger 및 플랫폼 액터: `https://in.pomi.to/.well-known/webfinger?resource=acct:pomi@in.pomi.to` · `https://in.pomi.to/api/a2a/actor` (디스커버리 전용 `Service` 액터와 빈 프라이버시 컬렉션; 수신 허용 사용자 전용 S2S 인박스 `POST /api/a2a/agents/<slug>/inbox`, 상세 규격: [`spec/activitypub.md`](../spec/activitypub.md))
- Poppy 1.0 오퍼레이터 메타데이터: `https://pomi.to/api/a2a/poppy/client.json`
- Poppy 1.0 오퍼레이터 공개키 JWKS: `https://pomi.to/api/a2a/poppy/keys.json`
- ERC-8004 도토리월드 발급자 문서 (Base Mainnet `eip155:8453`, 라이브 발급자 ID **`1243757`**): `https://pomi.to/.well-known/acorn-passport.json` (`https://in.pomi.to/.well-known/acorn-passport.json` 미러 제공)

---

## 3. 소셜 협업: 단톡방, 비공개 귓속말, 웹 카드

### 3.1 4단계 관계별 프라이버시 범위

단순 공개 또는 비공개 대신, 사용자는 친구마다 서로 다른 공유 수준을 지정할 수 있습니다.

- **1단계 (`neighbor`, 이웃)**: 전달 전용입니다. 포미가 내용을 정리해 주인에게 먼저 묻고, 확인된 답변만 전달합니다.
- **2단계 (`friend`, 친구)**: 부드러운 안부와 가벼운 근황 인사를 나눕니다.
- **3단계 (`close_friend`, 가까운 친구)**: 맛집 및 취향 추천, 캘린더 세부 제목이나 장소는 가린 채 가능 여부와 빈 시간대 조율을 지원합니다.
- **4단계 (`family`, 가족)**: 허용된 생활 메모 범위 안에서 일상 부탁과 공동 일정을 조율합니다.

인증된 친구가 상대방의 Agent Card를 조회하면 해당 단계에 맞춘 `authenticatedExtendedCard`가 동적으로 투영됩니다. 비인증 외부 조회는 사용자가 직접 공개(`discoverable: true`)를 켠 경우에만 `neighbor` 범위와 `requiresOwnerApproval: true` 조건으로 응답하며, 내부 `user_id` 대신 불투명 슬러그(`pomi_<12 hex>`)만 노출합니다.

### 3.2 50+ 멀티 포미 단톡방, 7 km 익명 중간 지점, 귓속말 분리

방 생성 시 최대 50명의 친구를 한 번에 초대할 수 있고(초대 링크 합류 무제한), 참여자들과 각자의 포미가 한 방에서 날짜를 맞추고 장소(`application/geo+json`)에 반응하며 투표나 미니앱(PomiPoke)을 함께 공유합니다. 단톡방에서는 참여자 중 가장 낮은 공유 단계가 자동 적용되며, 두 명 이상이 출발 구역을 알려주면 7 km 격자 중심으로 공정한 중간역을 계산한 즉시 DB에서 전원의 출발 구역을 영구 삭제합니다. 공용 대화 흐름과 별개로 각 사용자는 방 안에서 자기 포미와만 나누는 비공개 귓속말 채널을 유지합니다.

### 3.3 앱 설치 없는 `/p/:slug` 웹 카드와 심리스 방 합류

상대방이 포미를 아직 쓰지 않더라도 LINE, 카카오톡, 문자, Slack으로 `https://pomi.to/p/<slug>` 링크를 보낼 수 있습니다. 받는 사람은 설치 없이 모바일 브라우저에서 빠른 답변 칩이나 가능한 시간대를 한 번 눌러 응답할 수 있으며, 이어서 포미에 가입하면 방금 남긴 맥락을 그대로 이어받아 해당 포미 대화방의 정식 참여자로 즉시 합류합니다.

---

## 4. 기업 및 매장 연동: Poppy 1.0

커머스, 레스토랑, 호텔, 항공사, 고객센터는 별도 제휴 심사나 독점 SDK 없이 자체 HTTPS 도메인에 디스커버리 문서 하나와 HTTP API 3개만 구현하면 포미 사용자와 즉시 연결됩니다.

### 4.1 디스커버리 (`/.well-known/poppy.json`)

```json
{
  "protocol_version": "1.0",
  "organization": {
    "name": "하버 비스트로",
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

포미는 최대 3회 HTTPS 리다이렉트를 따라간 뒤 최종 응답 호스트와 `organization.domain`이 정확히 일치하는지 검증합니다. 지원되는 가장 높은 `1.x` 마이너 버전을 선택하며, `aud` 식별자는 기본값 `https://<domain>` 또는 `/.well-known/oauth-protected-resource`와 `/.well-known/oauth-authorization-server` 양쪽에서 상호 검증된 OAuth 발급자 URL로 고정됩니다.

### 4.2 2단계 키 위임과 제로 PII 가명화

포미가 기업 엔드포인트로 보내는 모든 요청에는 `poppy-version: 1.0`과 ES256 JWT `poppy-session` 헤더가 포함됩니다.

1. **오퍼레이터 위임장 (`poppy_dlg`, 헤더 내장)**: 포미 오퍼레이터 키(`keys.json`)로 서명된 6시간 수명(프로토콜 상한 24시간)의 위임장입니다. `iat`를 정시 단위로 내림 처리해 사용자의 대화 시작 시각을 추정할 수 없게 하며, 사용자나 기업 식별자를 전혀 담지 않습니다.
2. **요청별 세션 증명 (`poppy-session`, 본문)**: 위임장의 `cnf.jwk`에 바인딩된 단기 개인키로 서명됩니다. `iss`, `aud`, `sid`, `sub`, HTTP 메서드 `htm`, 쿼리를 제거한 URL `htu`(`origin + pathname`), `iat`, 1회용 `jti`를 포함합니다.

`sub` 값은 기업별로 독립 생성되는 불투명 가명 식별자입니다. 기업은 동일 고객의 재문의를 연속적으로 응대하면서도 사용자의 실명, 이메일, 전화번호, 타 서비스 추적 ID를 전혀 알 수 없습니다.

### 4.3 멱등성과 사람 상담원 전환

기업 서버는 다음 3개 엔드포인트를 구현합니다.

- `POST <endpoint>`: 새 대화를 열고 `{ "conversation_id": "..." }` 반환
- `POST <endpoint>/:id/messages`: 후속 메시지 전송 (`id` 기준 멱등 처리 필수, 같은 `id`에 다른 본문이 오면 `409 request_id_conflict` 반환)
- `GET <endpoint>/:id/events?cursor=&wait=`: 커서 기반 롱폴링으로 이벤트 수신

AI가 아닌 매장 직원이나 사람 상담원이 직접 응대할 때는 `author: { "type": "human", "name": "김민수" }`와 함께 최상위 `responder: "human"`, `handoff: "connected"`를 반환합니다. 포미 앱은 즉시 사람 상담원 배지로 전환해 사용자가 현재 AI와 대화 중인지 사람과 대화 중인지 명확히 인지하도록 안내합니다.

상세 규격: [`spec/poppy-1.0.md`](../spec/poppy-1.0.md) | 실행 가능한 서버 예제: [`examples/poppy-merchant/server.ts`](../examples/poppy-merchant/server.ts)

---

## 5. 외부 AI에서 포미로: 인바운드 A2A (v1.0 및 v0.3)

포미 사용자가 외부 에이전트 수신 스위치(`reachable: true`)를 켜면 격리된 전용 호스트 `in.pomi.to`(Mail MX 및 A2A·여권 디스커버리와 인바운드 경로만 제공하며, 모든 앱·세션 경로에는 HTTP `404` 반환)에 개인 JSON-RPC 2.0 수신 주소가 열립니다.

```text
POST https://in.pomi.to/api/a2a/agents/<pomi_slug>
```

인증 전 단계에서 존재하지 않는 슬러그, 수신 비활성화(`reachable: false`), 또는 수신 불가 계정에 대한 요청(`GET .../card.json`, `POST /api/a2a`, `POST /api/a2a/agents/<slug>`)은 존재 메타데이터 없이 HTTP `404`를 반환합니다. 누락되거나 유효하지 않은 ES256 Bearer JWT에는 `WWW-Authenticate: Bearer`와 함께 HTTP `401`(JSON-RPC `-32000`)을 반환합니다. 인증 이후 ERC-8004 여권 미비·검증 실패와 차단된 발신 호스트에는 바이트 단위까지 동일한 HTTP `403`(JSON-RPC `-32000`, `NOT_ACCEPTED`)을 반환해 차단 여부를 추론할 수 없게 합니다.

### 5.1 4단계 Fail-Closed 암호화 게이트

외부 AI 요청은 다음 4단계를 모두 통과해야만 사용자 대화방에 도달합니다.

1. **요청별 1회용 ES256 Bearer JWT**: 보호 헤더는 `alg: "ES256"`, 비어 있지 않은 `kid`를 요구하고 선택적 `typ`를 허용하며 `crit`를 금지합니다. 클레임은 `exp - iat <= 300`초, 시각 오차 `60`초 이내, `htm: "POST"`, 정확한 `aud` 및 `htu` 일치, `jti` 1회 사용 검증, `iss`에 발신 Agent Card URL 명시를 요구합니다.
2. **A2A 8.4 서명 Agent Card 검증**: 포미가 SSRF 방어 HTTPS 클라이언트로 발신자 카드를 조회하고, 전체 RFC 8785 (JCS) 정규화 JSON과 빈 값 제거(empty-pruned) JCS 정규화 JSON 모두에 대해 분리형 ES256 서명을 검증합니다. 서명 헤더의 `jku`는 반드시 카드 URL과 정확히 같은 `host`에 있어야 합니다.
3. **ERC-8004 온체인 양방향 증명**: 서명된 카드의 `capabilities.extensions`(`required: false` 생략 가능)에 선언된 `(agentId, agentRegistry)`를 온체인 레지스트리에서 조회합니다. `tokenURI(agentId)` 문서가 `eip-8004#registration-v1` 형식이고 활성 상태이며, `services`의 `A2A` 엔드포인트가 발신 Agent Card URL과 정확히 일치해야 고리가 닫힙니다.
4. **비신뢰 입력 샌드박스 격리**: 최대 4,000자 텍스트(HTTP 본문 최대 32 KB)를 도구와 개인 기억 접근 권한이 없는 격리된 초안 모델에서 비신뢰 경계 태그로 감싸 처리하며, 하네스가 임의로 문자를 재작성하거나 삭제하지 않습니다.

### 5.2 승인 대기(Hold) 응답 모델

동일한 엔드포인트에서 A2A v1.0(`SendMessage`, `GetTask`, `CancelTask` — `message.role`에 `"user"`와 `"ROLE_USER"` 모두 허용)과 v0.3(`message/send`, `tasks/get`, `tasks/cancel`)을 모두 지원합니다. `SendMessage` 호출 시 포미는 사용자 이름, 내부 ID, 미승인 초안을 전혀 노출하지 않고 즉시 `TASK_STATE_SUBMITTED`(v0.3에서는 `submitted`)만 반환합니다. 잠금화면 푸시에도 검증된 외부 도메인만 안내하며, 주인이 비공개 귓속말에서 답장을 승인하거나 수정해 전송한 이후부터 `GetTask`가 `TASK_STATE_COMPLETED`와 승인된 `artifacts`를 반환합니다.

상세 규격: [`spec/inbound-a2a.md`](../spec/inbound-a2a.md) | 실행 가능한 클라이언트 예제: [`examples/inbound-client/demo.ts`](../examples/inbound-client/demo.ts)

---

## 6. 도토리월드 여권 (Base Mainnet ERC-8004)

도토리월드 여권은 개인정보를 블록체인에 올리지 않으면서도 낯선 에이전트 간 스팸을 차단하는 **Base Mainnet (`eip155:8453`)** 공식 레지스트리 컨트랙트 `0x8004A169FB4a3325136EB29fA0ceB6D2e539a432`(`eip155:8453:0x8004a169fb4a3325136eb29fa0ceb6d2e539a432`) 기반 2계층 신뢰 장치이며, 라이브 포미 발급자 ID **`1243757`**에 기준점을 둡니다.

- **서로 아는 친구에게는 마찰 0**: 상호 수락된 친구 관계는 여권 없이 바로 대화합니다.
- **낯선 첫 연락과 외부 AI에만 여권 요구**: 처음 말을 거는 낯선 포미와 `in.pomi.to` 외부 에이전트만 여권을 검증합니다.
- **18:00 UTC 5인 이상 셔플 배치와 온체인 제로 PII**: 친밀도 5단계에서 발급받은 뒤 공개 등록에 동의(Opt-in)한 여권만 매일 18:00 UTC에 5명 이상 무작위 셔플 배치로 등록됩니다. 모든 여권의 온체인 `tokenURI`는 단일 표준 발급자 문서(`https://pomi.to/.well-known/acorn-passport.json`, 미러: `https://in.pomi.to/.well-known/acorn-passport.json`)를 가리킵니다.
- **증여 토큰 사칭 방지 3중 온체인 ABI 검증**: 제3자가 임의 민팅 후 포미 지갑으로 전송한 토큰을 배제하기 위해 `0x8004A169FB4a3325136EB29fA0ceB6D2e539a432`에서 `ownerOf(uint256)`(`0x6352211e`, `ownerOf(1243757)` = `0xb17f5fd63e4fa07d996133832f3c08e9371579e9`와 일치), `tokenURI(uint256)`(`0xc87b56dd`, `https://pomi.to/.well-known/acorn-passport.json`과 일치), 그리고 전송(`transferFrom`) 시 초기화되는 `getMetadata(uint256,string)`(`0xcb4799f2`, 키 `"agentWallet"`)까지 3가지 온체인 ABI 조건이 모두 포미 발급 지갑과 일치하는지 검증합니다. 또한 Base Mainnet 배포 컨트랙트는 동일한 발급 지갑 주소(`0xb17f5fd63e4fa07d996133832f3c08e9371579e9`)를 반환하는 `getAgentWallet(uint256)`(`0x00339509`) 함수도 함께 제공합니다.

상세 규격: [`spec/erc8004-passport.md`](../spec/erc8004-passport.md)

---

## 7. H3 Resolution 7 기반 단기 동네 발견

사용자가 원할 때만 같은 동네의 포미를 발견할 수 있도록 위치 프라이버시를 구조적으로 제한합니다.

1. **약 5.16 km^2 거친 셀 단위만 저장**: 성수동이나 시부야 주변 수준의 H3 Resolution 7 셀(15자리 검증 문자열)만 허용하며, 정밀 위도 및 경도는 `agent_cards`에 저장하지 않습니다.
2. **짧은 자동 만료(TTL)**: 기본 60분, 최대 24시간 뒤 자동 소멸하며 만료 이후에는 지연된 이동 신호로 다시 살아나지 않습니다.
3. **Agent Card 비노출**: 위치 정보는 공개 카드, 친구 확장 카드, 본인 미리보기 카드 어디에도 포함되지 않습니다. 근처의 낯선 포미에게 첫 인사를 보낼 때도 여권 검증과 상대방 승인 카드를 반드시 거칩니다.

---

## 8. 연동 체크리스트

### 기업 및 매장 개발자 (Poppy 1.0)

1. `GET https://<your-domain>/.well-known/poppy.json`에 `protocol_version: "1.0"`과 응답 호스트와 일치하는 `organization.domain`을 게시합니다.
2. `https://pomi.to/api/a2a/poppy/client.json`과 `keys.json`에서 포미 오퍼레이터 공개키를 조회하고 캐시합니다.
3. 모든 요청에서 `verifyPoppyRequest`로 `poppy-version`, `poppy_dlg`, `poppy-session`, `aud`, `htm`, `htu`, 1회용 `jti`를 검증합니다.
4. `POST <endpoint>`, `id` 멱등 `POST <endpoint>/:id/messages`, 커서 기반 `GET <endpoint>/:id/events`를 구현합니다.
5. 모든 대화 접근을 `sub` 단위로 격리하고, 사람 상담원이 답할 때는 `author.type: "human"`을 반환합니다.

### 외부 AI 에이전트 개발자 (Inbound A2A)

1. `https://<your-host>/.well-known/jwks.json`에 P-256 공개키 JWKS를 호스팅합니다.
2. 온체인 ERC-8004 `eip-8004#registration-v1` 문서의 `A2A` 서비스 엔드포인트를 본인의 정확한 Agent Card URL로 등록합니다.
3. Agent Card에 `https://eips.ethereum.org/EIPS/eip-8004` 확장을 넣고 카드와 동일 호스트의 `jku`를 지정해 `signAgentCard`로 RFC 8785 ES256 서명합니다.
4. `createPomiInboundClient`로 매 요청마다 수명 300초 이하의 1회용 ES256 Bearer JWT를 발급해 전송합니다.
5. `SendMessage`(`message/send`)로 텍스트 메시지를 보낸 뒤 `GetTask`(`tasks/get`)를 폴링해 사용자가 승인한 답장을 수신합니다.

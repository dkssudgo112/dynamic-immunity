# Dynamic Immunity 사용 설명서

[English](README.md) · **한국어** · [프로젝트 홈](../README.ko.md) · [CLI 레퍼런스](cli.ko.md) · [제품 연동](cli-onboard.ko.md) · [기업 정책](cli-control.ko.md)

[설치](#설치) · [첫 배포](#첫-배포) · [에이전트 보호](#에이전트-보호) · [모델 연결](#모델-연결) · [메신저 연동](#메신저-연동) · [운영 점검](#운영-점검) · [연동 문서](#연동-문서)

## 설치

Python 3.10 이상을 사용합니다. Python 가상 환경과 정책·사건 기록을 보관하는 설치 홈을 구분해서 관리합니다. 다음 명령은 버전을 고정한 소스 패키지를 설치합니다.

**Linux와 macOS**

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install https://github.com/dkssudgo112/dynamic-immunity/archive/refs/tags/v0.0.3.zip
immunity --version
```

**Windows PowerShell**

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install https://github.com/dkssudgo112/dynamic-immunity/archive/refs/tags/v0.0.3.zip
immunity --version
```

PowerShell에서 아래 셸 명령을 실행할 때는 줄 끝의 역슬래시를 빼고 한 줄로 이어서 입력하세요. 저장소를 내려받았다면 루트에서 `python -m pip install .`로 설치할 수 있습니다. `immunity demo dashboard`를 실행한 뒤 [127.0.0.1:9190](http://127.0.0.1:9190)을 엽니다. 데모는 준비된 응답과 임시 데이터를 사용합니다. 터미널에서 Ctrl+C를 누르면 종료됩니다. 실제 배포에 쓸 홈은 다음 단계에서 따로 만듭니다.

### 선택 패키지

저장소 루트에서 필요한 기능을 골라 설치합니다. 여러 패키지는 `python -m pip install ".[telemetry,mesh]"`처럼 한 번에 지정할 수 있습니다. 지원 버전은 [패키지 설정](../pyproject.toml)을 확인하세요.

| 패키지 | 용도 |
|---|---|
| `keyring` | 운영체제 키 저장소에 인증 정보 보관 |
| `bedrock` · `anthropic` | AWS Bedrock 또는 선택형 Anthropic SDK 사용 |
| `buttons` | Discord 기본 버튼의 상호작용 서명 검증 |
| `databases` | PostgreSQL, MySQL, SQLAlchemy 연동 |
| `telemetry` | OTLP/HTTP Protobuf와 정적 Collector YAML 지원 |
| `mesh` | Envoy용 gRPC, Protobuf, 인증서 처리 |
| `windows` | Windows 클라이언트와 서비스 연동 |

[Rust Edge](edge.md)는 Cargo로 따로 빌드합니다. 선택형 [Coraza 관찰기](waf.ko.md)에는 Go와 검증된 CRS 배포본이 필요합니다. 서명된 정책을 배포하기 전에 [기업 정책 준비 사항](enterprise.ko.md)을 확인하세요.

## 첫 배포

### 설치 홈 만들기

새 작업 디렉터리에서 관찰 모드로 시작합니다. `.immunity/`는 웹에서 제공하는 경로나 에이전트와 공유하는 소스 트리 밖에 두세요.

```sh
immunity init --mode observe --no-ai
immunity status
immunity ai status
```

홈 경로, 모드와 모델 연결 상태를 확인합니다. 특정 설치 환경은 `immunity --home HOME status`로 조회합니다. 서비스나 훅을 다른 디렉터리에서 실행할 때는 `IMMUNITY_HOME`을 지정합니다. 중앙 수집기, 독립 검토자와 현장 노드는 서로 다른 홈을 사용합니다.

### HTTP 연결

직접 관리하는 테스트 서비스를 `127.0.0.1:8000`에 띄운 뒤 초기화한 디렉터리에서 실행합니다. 프록시는 시작할 때 유인용 경로가 실제 앱에 있는지 GET 요청을 보내 확인합니다.

```sh
immunity proxy --upstream http://127.0.0.1:8000 --listen 127.0.0.1:8080 \
  --engine python --no-defender --dashboard 9190
```

같은 컴퓨터에서 [프록시](http://127.0.0.1:8080), [대시보드](http://127.0.0.1:9190), [Prometheus 지표](http://127.0.0.1:9190/metrics)를 확인합니다. 이 명령은 Python 엔진을 지정하고 백그라운드 작업자를 끕니다. 사건 처리, 예약 작업과 메신저 연동을 시작할 때는 `--no-defender`를 빼고 재시작합니다.

- `mode` (기본값 `enforce`) `observe`에서는 엔진의 판정을 기록합니다. 프록시의 형식 검사와 별도 현장 정책은 계속 적용됩니다.
- `proxy --listen` (기본값 `0.0.0.0:8080`) 외부에서 접속할 필요가 없다면 루프백 주소를 지정합니다.
- `--engine` (기본값 `auto`) 지원하는 환경에서 사용 가능한 Rust Edge를 우선합니다. 프록시에서 TLS를 처리할 때는 Python을 사용합니다.
- `server.trust_forwarded_for` (기본값 `false`) 신뢰하는 프록시 뒤에서만 켭니다. 실제 프록시 수와 `forwarded_hops`가 일치하는지 확인합니다.
- `server.max_wait_ms` · `server.overload` (기본값 `50` · `allow`) 대기 한도를 초과하면 Python 엔진이 요청을 판정하지 못하고 통과시킬 수 있습니다. `not_judged`를 확인합니다.
- `learning.observe_seconds` (기본값 `86400`) 새 규칙은 기본적으로 하루 동안 일치 여부를 관찰합니다. 설치 전체의 관찰 모드와 별개입니다.
- `control.enabled` (기본값 `false`) 기업용 수집기와 서명된 현장 정책은 따로 설정합니다.

기존 프록시에 연결하려면 `immunity authz --print-nginx`로 설정을 출력하고 장애 시 동작을 검토합니다. [외부 인가 서비스](deployment.md#behind-nginx-envoy-or-traefik)는 메타데이터만 받습니다. 본문 검사가 필요하면 [프록시나 미들웨어](deployment.md#what-is-read-of-a-body)를 사용합니다. [프록시 옵션](cli.ko.md#proxy) · [시작 전 검증](managed-gates.ko.md#6-웹-서비스를-열기-전-학습)

### 차단 모드로 전환하기 전

1. 접속자 식별, 프록시 경유 횟수, 검사 지점까지 실제로 전달되는 작업을 확인합니다.
2. [`immunity keep`](cli.ko.md#keep)으로 정상 요청을 등록합니다. `immunity keep list`, `immunity antibody list`, `immunity check-normal`을 확인합니다. 정상 사례나 학습한 차단 규칙이 없을 때 충돌이 0건이어도 안전성이 검증된 것은 아닙니다.
3. [과부하 처리](deployment.md#when-there-is-more-traffic-than-the-guard-can-judge), 백업과 복구 방법을 검토합니다. 저장된 표본에 민감한 정보가 있는지도 확인합니다.
4. 검토를 마친 뒤 해당 홈의 `config.json`에서 `"mode": "enforce"`를 설정하고 서비스를 재시작합니다. 일부 트래픽부터 적용하고 문제가 생기면 이전 설정을 복원합니다.

## 에이전트 보호

`immunity install-hooks`로 Claude Code 설정을 미리 봅니다. 검토 후 `immunity install-hooks --write --scope project`로 프로젝트 설정을 백업하고 훅을 병합합니다. 훅은 도구 실행 전후에 작동합니다. 무인 실행 환경에서는 `agent.headless`가 확인 요청을 어떻게 처리하는지 검토하세요.

표준 입출력 MCP 서버는 클라이언트의 실행 파일을 `immunity`로 지정하고 인자에 `mcp-proxy --name SERVER -- COMMAND ARGUMENTS`를 넣습니다. 실제 서버의 각 인자는 구분해서 전달합니다. `immunity mcp pins`로 도구 정의를 확인합니다. 보류된 변경을 검토한 뒤에만 `immunity mcp approve SERVER TOOL`로 승인하세요. [훅과 프록시 설정](deployment.md#ai-agents) · [CLI 옵션](cli.ko.md#에이전트-보호)

## 모델 연결

`immunity ai catalog`는 네트워크 호출 없이 설치된 도구를 확인합니다. 대화형 설정은 `immunity ai setup`으로 시작합니다. 전송 모드는 설치 환경 전체에 적용됩니다. `off`는 모델 호출 중지, `local`은 숫자로 된 루프백 주소만 허용, `routed`는 명시적으로 등록한 CLI와 외부 경로 허용입니다. 로컬 서버가 요청을 다른 곳으로 보낼 수 있으니 서버 설정도 확인하세요.

### 명령으로 등록하기

새 설치 홈에서 아래 세 가지 중 **하나만** 선택합니다. 모두 같은 이름의 `analyst` 프로필을 만듭니다. `MODEL_ID`에는 실제 사용 가능한 모델 ID를 넣습니다. 이 명령들은 연결 시험을 생략합니다. 사건 기록을 조사하고 규칙을 제안하도록 허용하며, 호출 한도는 UTC 기준 하루 네 번입니다. 접속자 격리 권한은 부여하지 않습니다.

**Codex CLI**

```sh
immunity ai add analyst --provider codex --mode routed --auth cli \
  --roles investigate --allow events --actions propose --daily-calls 4
```

**로컬 Ollama 서버**

```sh
immunity ai add analyst --provider ollama --mode local --model MODEL_ID --no-auth \
  --roles investigate --allow events --actions propose --daily-calls 4
```

**OpenAI Responses API**

```sh
immunity ai add analyst --provider openai-responses --model MODEL_ID \
  --key-env OPENAI_API_KEY --mode routed \
  --roles investigate --allow events --actions propose --daily-calls 4
```

Codex, Gemini CLI와 Antigravity는 서비스 계정의 기존 CLI 로그인을 사용합니다. Claude Code 자동 호출에는 별도 `IMMUNITY_CLAUDE_CLI_API_KEY`가 필요합니다. 명령행에 키 원문을 넣지 마세요. 환경 변수, 비공개 파일 또는 운영체제 키 저장소를 참조할 수 있습니다. [인증 옵션](cli.ko.md#ai-auth) · [지원 프로필](ai-gateway.ko.md)

### 검증과 운영

`immunity ai status`는 저장된 상태만 읽습니다. `unchecked`인 프로필에도 작업이 배정될 수 있습니다. 실제 추론을 확인하려면 모델, 전송 대상과 한도를 점검한 뒤 `immunity ai test analyst`를 실행합니다. 이 과정에서 비용이 들 수 있습니다. 설정 후 작업자를 재시작하세요.

| 작업 | 명령 |
|---|---|
| 최근 7일 사용량 확인 | `immunity ai usage --days 7` |
| 프로필 한도와 역할별 호출 순서 확인 | `immunity ai status` |
| 데이터 접근 및 작업 권한 옵션 확인 | `immunity ai edit --help` |
| 프로필을 보존하고 모델 호출 중단 | `immunity ai off` |

기본 공통 한도는 UTC 기준 하루 100회입니다. 특정 프로필에 더 낮은 한도를 둘 수 있습니다. CLI에 금액 한도를 적용하려면 호출당 고정 단가가 필요합니다. CLI 내부 토큰 수는 제어할 수 없습니다. [비용과 권한 설정](ai-gateway.ko.md)에서 `research`, `review`, `survey`, `patch` 역할별 데이터 범위도 확인하세요.

## 메신저 연동

봇 토큰은 작업자를 실행하는 계정의 환경 변수로 전달합니다. [설정 양식](channels.md#configuration)을 참고해 `config.json`의 `outbox.channels`에 사용할 채널을 추가합니다. 채널마다 고유한 이름을 지정하세요.

- **[Slack](channels.md#slack)** · `IMMUNITY_SLACK_TOKEN`<br>`channel`에 대화방 ID, `approvers`에 멤버 ID를 넣고 봇을 초대합니다.
- **[Discord](channels.md#discord)** · `IMMUNITY_DISCORD_TOKEN`<br>숫자로 된 채널과 사용자 ID를 문자열로 지정합니다. 메시지 읽기와 기록 조회 권한을 확인하세요.
- **[Telegram](channels.md#telegram)** · `IMMUNITY_TELEGRAM_TOKEN`<br>`chat`은 대화방 ID, `approvers`는 사용자 ID입니다. 여러 프로그램이 동시에 업데이트를 읽지 않게 합니다.
- **[웹훅](channels.md#webhook)** · `url_env`로 지정한 변수<br>JSON 알림을 전송합니다. 수신 측에는 승인 권한이 없습니다.

작업자를 재시작합니다. 프록시와 인가 서비스는 기본적으로 작업자를 함께 시작합니다. 미들웨어나 훅만 사용한다면 같은 홈을 지정해 `immunity defender run`을 실행합니다. 답글과 이모지 반응은 주기적으로 조회합니다. [Slack·Discord 기본 버튼](channels.md#optional-native-slack-and-discord-buttons)은 서명된 콜백을 따로 설정합니다. `review-buttons`와 `authz`는 기본 포트가 모두 9191이므로 함께 실행할 때는 포트를 구분하세요.

### 담당자 검토와 승인

```mermaid
flowchart TD
    D["Defender가 검토 요청 생성"] --> Q["발송 대기열에 요청 ID, 근거, 만료 시각 저장"]
    Q --> C["Slack · Discord · Telegram"]
    Q --> L["대시보드 · CLI"]
    Q -.-> W["웹훅 · 알림 전용"]
    C --> R["승인 담당자"]
    L --> R
    R -->|질문| F["근거 조회 또는 재분석"]
    F -->|기존 요청과 기한 유지| R
    R -->|승인| V{"승인 대상과 현재 작업이 일치하는가?"}
    V -->|일치| P["작업별 검증과 필수 서명 확인"]
    R -->|거절| S["실행 중단"]
    V -->|불일치| S
    Q -->|기한 만료| S
    P -->|통과| E["승인한 단계 실행 및 결과 기록"]
    P -->|실패| S
    classDef decision fill:#e5f7f3,stroke:#137568,color:#103b32
    classDef stop fill:#fff0ed,stroke:#bd3f36,color:#732522
    class R,V,E decision
    class S stop
    linkStyle default stroke:#6084ad,stroke-width:1.6px
```

- 알림만 받으려면 `"approvers": []`를 사용합니다. 승인 요청 자체를 보내지 않으려면 `"approvals": false`를 설정합니다. 검토자 목록을 바꾸면 새 요청부터 반영됩니다.
- `immunity approvals list`와 `immunity approvals show ID`로 대기 상태와 원문을 확인합니다. 메신저에 실제 도착했는지는 해당 채널에서 따로 확인합니다.
- 원본에 `info`, `analyze`, `research`, `ask`로 답해 추가 근거를 요청합니다. 질문해도 대상과 기한은 바뀌지 않습니다. AI 추가 설명은 기본적으로 꺼져 있습니다.
- 승인권자는 `approve ID` 또는 `deny ID`로 결정합니다. 첫 유효 판정이 적용됩니다. 같은 조회 주기에 상반된 결정이 들어오면 거절합니다. 기본 30분의 기한을 넘겨도 거절됩니다.
- 감사 이력에서 결과를 확인합니다. 승인 효력은 지정한 단계에 한정됩니다. 기업 정책에는 독립 서명과 시범 운영 근거가 더 필요합니다.

[승인 구조](architecture.md#human-review) · [승인 전 질문과 재분석](review-questions.ko.md) · [전송 오류 점검](channels.md#when-something-does-not-work)

## 운영 점검

| 항목 | 확인 명령 | 관련 문서 |
|---|---|---|
| 작업자 상태 | `immunity defender status` | [예약 작업](defender.md) |
| 사건 조사 | `immunity incidents ID` | [타임라인 화면](assets/screen-incident.png) |
| 학습한 규칙 | `immunity antibody list` | [적용 범위와 폐기](rules.md#lifecycle) |
| 정상 업무 충돌 | `immunity check-normal` | [정상 요청 등록](deployment.md#requests-that-must-keep-working) |
| 복제본 대조 | `immunity arena --surface league --replica-only` | [복제 범위와 한계](arena-league.ko.md) |
| 학습 이력 | `immunity evolve --lineage` · `immunity dream` | [학습기](hyperagents.ko.md) · [메모리](memory.ko.md) |
| 운영 결과 | `immunity outcomes --days 30 --daily` | [관측 누락](cli.ko.md#outcomes) |
| 업데이트 및 패치 | `immunity update list` · `immunity patch list` | [보안 권고](deployment.md#security-updates) · [패치](deployment.md#code-fixes) |

대시보드는 루프백에서 열리며 승인 기능이 있습니다. 외부에 공개하지 마세요. `config.json`, SQLite 저장소, 백업과 인증 정보에 대한 접근을 제한합니다. [보관 항목](safety.md#what-is-stored), [외부 전송](safety.md#what-the-model-sees), [장애 시 동작](safety.md#if-the-guard-fails)을 확인하세요.

## 연동 문서

| 분야 | 안내 |
|---|---|
| 배포 | [HTTP와 에이전트](deployment.md) · [Edge](edge.md) · [WAF](waf.ko.md) · [Fleet](fleet.md) · [위협 모델](threat-model.md) |
| 관리형 현장 | [기업 정책](enterprise.ko.md) · [실행 전 검사](managed-gates.ko.md) · [자산 관리](managed-assets.ko.md) · [카탈로그](catalogs.ko.md) |
| 신규 제품 | [온보딩](onboarding.ko.md) · [어댑터](connecting-products.ko.md) · [확장](extensions.ko.md) · [연동 시험](inventory-labs.md) |
| 관측 | [OpenTelemetry](telemetry.ko.md) · [호스트 감사](host-audit.ko.md) · [명부](inventory.ko.md) · [인그레스](ingress.ko.md) |
| 인증·인프라 | [세션](sessions.ko.md) · [Guacamole](guacamole.ko.md) · [가상화](virtualization.ko.md) · [Envoy](mesh.ko.md) · [복구](recovery.ko.md) |
| 데이터 접근 | [DB](databases.ko.md) · [직접 접속](database-views.ko.md) · [TCP 세션](stream-access.ko.md) · [Windows](windows-stream.ko.md) · [명령](stream-commands.ko.md) · [쓰기 보호](write-protection.ko.md) |

## 평가와 연구

[벤치마크 범위](../benchmarks/README.md), [HTTP·에이전트 대조 연구](../benchmarks/external/README.md), [성능 측정 조건](performance.md)을 확인하세요. [오프라인 검토 명령](cli.ko.md#오프라인-검토)은 입력한 기록을 사용하며 운영 트래픽을 차단하지 않습니다.

[네트워크](network-queue.ko.md) · [사건 순위](incident-priority.ko.md) · [판정 지연](review-cycle.ko.md) · [인증·접촉](access-relations.ko.md) · [업무 기록](workday-review.ko.md) · [연구 자원 배분](research-lab.ko.md) · [예측](hypotheses.ko.md)

[아키텍처](architecture.md) · [코드 안내](internals.md) · [취약점 신고](../SECURITY.md) · [기여하기](../CONTRIBUTING.md) · [변경 이력](../CHANGELOG.md)

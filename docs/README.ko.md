# Dynamic Immunity 사용 설명서

[English](README.md) · **한국어** · [프로젝트 홈](../README.ko.md) · [CLI 레퍼런스](cli.ko.md) · [제품 연동](cli-onboard.ko.md) · [기업 정책](cli-control.ko.md)

[설치](#설치) · [첫 배포](#첫-배포) · [에이전트 보호](#에이전트-보호) · [모델 연결](#모델-연결) · [메신저 연동](#메신저-연동) · [운영 점검](#운영-점검) · [연동 문서](#연동-문서) · [평가와 연구](#평가와-연구)

[방어 지식 그래프](knowledge.ko.md) · [방어 규칙](rules.md#lifecycle) · [정상 업무 보호](cli.ko.md#keep) · [격리 훈련](arena-league.ko.md) · [학습 방식](../README.ko.md#지속적인-학습) · [담당자 승인](#담당자-검토와-승인) · [복구](recovery.ko.md)

## 설치

Python 3.10 이상 가상 환경에 사전 릴리스 0.2.0을 설치합니다. 다음 명령은 패키지 설치 위치와 정책·사건 기록을 보관하는 서비스 홈을 구분합니다. 소스가 있다면 설치 단계에서 압축 파일 URL 대신 이 버전의 저장소 루트에서 `python -m pip install .`을 실행하세요.

**Linux와 macOS**

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install https://github.com/dkssudgo112/dynamic-immunity/archive/refs/tags/v0.2.0.zip
immunity --version
```

**Windows PowerShell**

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install https://github.com/dkssudgo112/dynamic-immunity/archive/refs/tags/v0.2.0.zip
immunity --version
```

아래 셸 예제는 PowerShell에서 한 줄로 합치고 줄 끝의 역슬래시를 뺍니다. 서비스 없이 체험하려면 `immunity demo dashboard`를 실행하고 [대시보드](http://127.0.0.1:9190)에 터미널의 일회용 코드를 입력하세요. 미리 준비한 모델 응답을 사용합니다. Ctrl+C로 종료하면 실습 데이터가 정리됩니다.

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

[Rust Edge](edge.md)는 Cargo로 따로 빌드합니다. [웹 배포판](waf.ko.md)에는 Coraza와 CRS가 포함됩니다. 새 홈은 WAF 관찰로 시작하고, 승인 후 재시작하면 차단합니다. Go는 직접 빌드할 때 필요합니다. 서명된 정책을 배포하기 전에 [기업 정책 준비 사항](enterprise.ko.md)을 확인하세요.

## 첫 배포

### 기존 설치 전환

0.2.0으로 전환할 때는 기존 홈을 백업하고 같은 버전으로 프록시와 작업자를 함께 갱신하세요. Rust Edge를 사용하면 다시 빌드하세요. [릴리스](https://github.com/dkssudgo112/dynamic-immunity/releases/tag/v0.2.0)의 경량판과 웹판은 같은 Python 패키지입니다. 같은 버전에서 배포판을 바꾸려면 선택한 휠에 `python -m pip install --force-reinstall --no-deps`를 사용하세요. 기존 홈의 WAF 설정은 유지됩니다.

0.1.0 이전 버전에서 업그레이드할 때는 [Claude Code 훅](cli.ko.md#install-hooks)에 신뢰할 홈을 지정해 다시 설치하고 Traefik과 Envoy는 [프록시 종류](cli.ko.md#authz)를 지정합니다. [대시보드](cli.ko.md#dashboard)는 터미널의 일회용 코드로 로그인합니다. Fleet은 허브부터 업데이트하세요. 기존 CVE 초안은 관찰 전용이므로 [임시 보호 범위](virtual-patching.ko.md)를 확인하세요.

### 설치 홈 만들기

관리자 터미널에서 운영자 전용 홈을 지정합니다. 웹에서 제공하는 경로와 에이전트가 쓰는 소스 트리 밖에 두세요. 앞서 같은 홈으로 `protect --ai`를 시작했다면 초기화는 건너뜁니다. 설정 중에 소스 폴더를 한 번 묻습니다. 폴더를 알려 주면 패키지의 취약점을 확인하고, 코드를 읽도록 허용한 AI가 약점을 찾아 수정안을 준비합니다. [승인하기 전에는 아무것도 바꾸지 않습니다](deployment.md#code-fixes). 그냥 넘어갔다면 나중에 `immunity init --source 폴더`로 지정할 수 있습니다. 새 설치에서 로컬 규칙만 사용하려면 `--ai` 대신 `--no-ai`를 지정합니다.

```sh
immunity --home "$HOME/.immunity-site" init --ai
immunity --home "$HOME/.immunity-site" status
immunity --home "$HOME/.immunity-site" ai status
```

아래 명령을 실행할 각 터미널과 서비스에서 같은 홈을 지정합니다. Linux와 macOS는 `export IMMUNITY_HOME="$HOME/.immunity-site"`, PowerShell은 `$env:IMMUNITY_HOME = "$HOME/.immunity-site"`를 사용합니다. `--home`을 명시하면 해당 경로가 우선합니다. 중앙 수집기, 독립 검토자와 현장 노드는 별도 홈을 사용합니다.

### HTTP 연결

직접 관리하는 HTTP 서비스가 같은 호스트의 8000번 포트에서 실행 중일 때 사용합니다. 새 홈은 기본 차단 모드입니다. 아래 명령은 등록된 정상·제한 사례를 점검하고 원본에 유인 경로 확인용 GET 요청을 보냅니다. 실행 중인 사이트 작업자가 있으면 같은 대기열을 중복 처리하지 않습니다.

```sh
immunity protect --upstream http://127.0.0.1:8000
```

앞단의 요청을 [프록시](http://127.0.0.1:8080)로 보내고 원본 직접 접근을 제한하세요. 정상 요청을 보낸 뒤 몇 초 기다렸다가 같은 홈을 사용하는 두 번째 터미널에서 다음 명령을 실행합니다.

```sh
immunity status --json
immunity dashboard --port 9190
```

`engine.protect_last_decision.proxy`의 시각이 새 요청 뒤 갱신됐는지 확인합니다. `defender.worker.lease`는 작업자 상태입니다. [대시보드](http://127.0.0.1:9190)에는 5분 안에 터미널의 일회용 코드를 입력합니다. 로그인은 해당 탭에서 1시간 동안 유효합니다. `/metrics`를 포함한 데이터 조회에는 인증 쿠키와 탭 토큰이 모두 필요합니다.

- `mode` (기본값 `enforce`) `observe`에서는 엔진의 판정을 기록합니다. 프록시의 형식 검사와 별도 현장 정책은 계속 적용됩니다.
- [`protect`](cli.ko.md#protect)는 Python 엔진을 사용합니다. 기본 주소는 HTTP 프록시 `127.0.0.1:8080`, 외부 인가 서비스 `127.0.0.1:9191`입니다. `--port`로 바꿀 수 있습니다.
- Rust Edge, 직접 TLS 종료 또는 별도 수신 주소가 필요하면 `proxy` 명령을 사용하세요. `proxy --listen`의 기본값은 `0.0.0.0:8080`입니다. `--engine auto`는 지원 환경에서 Rust를 우선하며 프록시가 TLS를 처리할 때는 Python을 사용합니다.
- `server.trust_forwarded_for` (기본값 `false`) 신뢰하는 프록시 뒤에서만 켭니다. 실제 프록시 수와 `forwarded_hops`가 일치하는지 확인합니다.
- `server.max_wait_ms` · `server.overload` (기본값 `50` · `allow`) 대기 한도를 초과하면 Python 엔진이 요청을 판정하지 못하고 통과시킬 수 있습니다. `not_judged`를 확인합니다.
- `learning.observe_seconds` (기본값 `86400`) 새 규칙은 기본적으로 하루 동안 일치 여부를 관찰합니다. 설치 전체의 관찰 모드와 별개입니다.
- `control.enabled` (기본값 `false`) 기업용 수집기와 서명된 현장 정책은 따로 설정합니다.

기존 프록시는 `immunity protect --authz nginx`, `--authz traefik`, `--authz envoy` 중 실제 앞단에 맞춰 선택합니다. nginx 설정은 `immunity authz --print-nginx`로 미리 봅니다. [외부 인가](cli.ko.md#authz)는 메타데이터만 검사합니다. 본문에는 [프록시·미들웨어](deployment.md#servers)가 필요합니다. [시작 전 검증](cli.ko.md#prepare)도 확인하세요.

### 차단 모드로 전환하기 전

관찰부터 시작하려면 별도 홈을 사용하세요. 아래 예제는 앞의 차단 모드와 별도로 8081번 포트에서 실행합니다. 관찰 결과를 점검할 때도 같은 `--home`을 지정하세요. `protect`는 기존 관찰 홈을 임의로 차단 모드로 바꾸지 않습니다.

```sh
immunity --home "$HOME/.immunity-observe" init --mode observe --no-ai
immunity --home "$HOME/.immunity-observe" proxy --upstream http://127.0.0.1:8000 --listen 127.0.0.1:8081
```

1. 접속자 식별, 프록시 경유 횟수, 검사 지점까지 실제로 전달되는 작업을 확인합니다.
2. [`immunity keep`](cli.ko.md#keep)으로 정상 요청을 등록합니다. `immunity keep list`, `immunity antibody list`, `immunity check-normal`을 확인합니다. 정상 사례나 학습한 차단 규칙이 없을 때 충돌이 0건이어도 안전성이 검증된 것은 아닙니다.
3. [과부하 처리](deployment.md#when-there-is-more-traffic-than-the-guard-can-judge), 백업과 복구 방법을 검토합니다. 저장된 표본에 민감한 정보가 있는지도 확인합니다.
4. 검토를 마친 뒤 해당 홈의 `config.json`에서 `"mode": "enforce"`를 설정하고 서비스를 재시작합니다. 일부 트래픽부터 적용하고 문제가 생기면 이전 설정을 복원합니다.

### 전체 기능과 기본값

새로 설치했을 때의 상태입니다. 설정은 `config.json`에 적혀 있고, 바꾼 뒤 다시 시작하면 적용됩니다. 이미 쓰고 있는 설치는 업데이트해도 설정이 그대로입니다. `immunity init --recommended`를 실행하면 새 설치와 같은 기능이 켜집니다.

<!-- features -->
| 기능 | 하는 일 | 새 설치 | 설정 |
|---|---|---|---|
| **방어** | | | |
| 내장 규칙 | 알려진 웹 공격(규칙 23개)과 AI 에이전트 공격(14개)을 막음 | 켜짐 | `immunity status` |
| 단계별 제재 | 위험이 쌓이면 감시, 지연, 차단으로 넘어감 | 켜짐 | `"stages"` |
| 유인 페이지 | 가짜 `/.env` 같은 페이지로 침입자를 찾음 | 켜짐 | `server.decoys.enabled` |
| 요청 폭주 감지 | 사람이 보낼 수 없는 속도로 요청하는 접속자를 찾음 | 켜짐 | `server.burst.requests` |
| 탐색 감지 | 없는 페이지를 계속 여는 접속자를 찾음 | 켜짐 | `server.probe.misses` |
| 에이전트 정보 유출 확인 | 외부 글을 읽고 민감한 데이터를 만진 에이전트가 밖으로 보내려 하면 물어봄 | 켜짐 | `agent.confirm_after_untrusted` |
| 목록에 없던 MCP 도구 | 호출을 거절함 | 켜짐 | `agent.mcp_require_pin` |
| [남의 기록과 관리자용 내용](owners.md) | 다른 사람에게 갈 응답이 나가면 알림. `enforce`로 바꾸면 막음 | 켜짐: `observe` | `server.owners.mode` |
| **학습** | | | |
| [규칙](rules.md) | 배운 규칙을 시험하고, 관찰하고, 적용하고, 폐기함 | 켜짐 | `learning.enabled` |
| [관찰 중 차단](arena.md) | 실제 공격에서 배운 규칙은 관찰하는 동안에도 처음 온 접속자를 막음 | 켜짐 | `learning.contain_while_observing` |
| [조사, 순찰, 검토](defender.md) | AI가 공격을 조사하고, 놓친 공격을 찾고, 서로의 규칙을 검토함 | 켜짐, 모델 1개 필요(검토는 2개) | `defender.enabled` |
| 사건 직전의 요청 | 조사하는 AI에게 접속자가 바로 전에 보낸 요청을 보여 줌 | 켜짐: 15분 | `server.recent_context_seconds` |
| 지난 판정 | 비슷한 사건을 사람이 어떻게 판정했는지 알려 줌 | 켜짐 | `knowledge.recall` |
| [경험](defender.md#by-itself) | 공격에서 배운 것으로 지침서를 고치고, 규칙을 쓰거나 조사할 때 읽음 | 켜짐, 모델 필요 | `experience.auto` |
| 경험 공유 | 다른 서비스와 지침서를 나눔 | 꺼짐, 지침서를 관리할 서버 주소 필요 | `experience.hub` |
| [방어 실험](architecture.md#learning-algorithms) | 6시간마다 규칙을 찾는 방법을 비교함 | 켜짐 | `learning.strategy_search` |
| [드리밍](memory.ko.md) | 되풀이되는 빈틈을 찾아 지침서를 다시 읽게 함 | 켜짐 | `dreaming.enabled` |
| [학습 방법 연구](hyperagents.ko.md) | AI가 학습 프로그램을 고쳐 봄. 하루 최대 4번 호출 | 켜짐, API 키 필요 | `defender.roles.research` |
| AI가 내는 연습 문제 | 매일 하는 [모의 대결](arena.md)에 문제를 하나 더함 | 켜짐, 연구 모델 필요 | `learning.arena_red_models` |
| **소프트웨어** | | | |
| [보안 권고](deployment.md#security-updates) | 쓰는 소프트웨어를 OSV와 대조함 | 켜짐, 소프트웨어 목록 필요 | `feeds.osv_enabled` |
| 실제 악용 여부 | 미국 CISA가 악용을 확인한 취약점을 표시함 | 켜짐, 소프트웨어 목록 필요 | `feeds.kev` |
| 가짜 파일 | 누군가 건드리면 알림 | 켜짐, 먼저 심어야 함 | `sensors.canaries` |
| **소스 코드** | | | |
| 소스 폴더 | 아래 기능은 모두 이 폴더를 알려 주면 시작됨 | 꺼짐, `init --source 폴더`로 지정 | `patch.source` |
| [코드 점검](defender.md#reviews-of-the-code) | AI가 약점을 찾고, 코드가 바뀌면 다시 봄. 하루 최대 1번 | 켜짐, 폴더와 모델 필요 | `defender.timers.source` |
| [코드 수정안](deployment.md#code-fixes) | 공격이 통과했을 때 AI가 쓰고 사람이 승인함 | 켜짐: 하루 2건, 폴더와 `claude` 또는 `codex` 필요 | `patch.daily` |
| 점검에서 찾은 약점의 수정안 | 공격이 없어도 한 번에 약점 4개까지 묶어서 씀 | 켜짐, 필요한 것은 코드 수정안과 같음 | `patch.from_review` |
| [패키지 새 버전](deployment.md#new-versions) | 공개된 취약점이 고쳐진 버전으로 바꾸는 수정안을 만들고 사람이 승인함 | 켜짐, git 저장소인 폴더 필요 | `patch.versions` |
| 승인 전에 시험 | 승인을 묻기 전에 수정안으로 시험을 돌림. 꺼 두면 승인한 뒤 병합하기 전에 돌림 | 꺼짐 | `patch.test_before_approval` |
| **설정해야 켜지는 기능** | | | |
| [같은 서비스의 여러 서버](fleet.md) | 차단과 규칙을 나눔 | 꺼짐, 비밀값 필요 | `fleet.token` |
| [메시지와 승인](channels.md) | Slack, Discord, Telegram, 웹훅 | 꺼짐, 토큰 필요 | `outbox.channels` |
| [승인 요청에 대한 대화](review-questions.ko.md) | 검토하는 사람의 질문에 AI가 채팅으로 답함 | 꺼짐, 채널 필요 | `outbox.review_ai` |
| 로그 감시 | 다른 프로그램의 로그를 읽음 | 꺼짐, 경로 필요 | `sensors.logs` |
| [지식 교환](knowledge.md) | 검토를 마친 내용을 다른 설치와 나눔 | 꺼짐, 상대 필요 | `knowledge.publish` |
| 묻지 않고 거절 | 사람에게 물어볼 일을 모두 거절함 | 꺼짐 | `agent.headless` |
| [기업용 통합 제어](enterprise.ko.md) | 여러 현장에 서명한 정책을 적용함 | 꺼짐, 키 필요 | `control.enabled` |
<!-- /features -->

아래 네 가지는 직접 결정하기 전에는 켜지 않는 것이 좋아서 꺼 두었습니다.

| 꺼 둔 것 | 이유 |
|---|---|
| 응답 막기(`server.owners.mode`를 `enforce`로) | [시험](autonomy.ko.md)에서 새로 온 사람의 정상 요청을 1~2% 막았습니다. 며칠 동안 `immunity spots`에 정상 업무가 섞이는지 먼저 확인하세요. |
| 승인 전에 시험(`patch.test_before_approval`) | AI가 쓴 코드를 아무도 보지 않은 채 실행하게 됩니다. AI가 공격자의 요청을 읽고 쓴 코드일 수도 있습니다. `patch.test_command`가 컨테이너를 띄운다면 켜도 됩니다. |
| 묻지 않고 거절(`agent.headless`) | 확인하고 진행할 수 있던 일까지 모두 거절합니다. |
| 과부하일 때 거절(`server.overload`를 `deny`로) | 50ms 안에 판정하지 못한 요청은 통과시키고 경고를 남깁니다. `deny`로 바꾸면 더 안전하지만, 방어가 느려질 때 서비스도 멈춥니다. |

명령으로 쓰는 기능은 다음과 같습니다.

| 하는 일 | 명령 |
|---|---|
| 연결 | `proxy`, `authz`, `protect`, `install-hooks`, `mcp-proxy`, `fleet`, `edge` |
| 상태 보기 | `status`, `incidents`, `antibody`, `spots`, `owners`, `experience`, `dashboard`, `outcomes`, `memory`, `knowledge` |
| 방어 강화 | `survey`(코드 점검), `contract`(페이지가 받을 입력 정하기), `virtual`(임시 패치), `canary`(가짜 파일 심기), `waf`(Coraza 방화벽. 웹용 패키지에서는 관찰부터 시작), `keep`(꼭 되어야 하는 요청 등록) |
| 수정과 업데이트 | `spots repair`, `patch`, `update`, `respond`, `watch`, `feed` |
| 훈련과 측정 | `drill`, `arena`, `evolve`, `dream`, `gaps`, `adapt`, `check-normal` |
| 공유 | `experience`, `vaccine`, `fleet` |

자세한 사용법은 [명령 안내](cli.ko.md)에 있습니다. 경험 공유와 소유자 확인, 공격 뒤 소스 수정의 효과는 가상 서비스로 쟀고([경험 공유](autonomy.ko.md), [소스 수정](repair.ko.md)), 실제 서비스에서는 아직 확인하지 않았습니다.

## 에이전트 보호

`immunity install-hooks`로 Claude Code 설정을 미리 봅니다. 검토 후 `immunity install-hooks --write --scope project`로 프로젝트 설정을 백업하고 훅을 병합합니다. 훅은 도구 실행 전후에 작동합니다. 무인 실행 환경에서는 `agent.headless`가 확인 요청을 어떻게 처리하는지 검토하세요. 업그레이드 시 신뢰할 홈을 지정해 훅을 다시 등록합니다. 훅만 사용하는 경우 같은 홈에서 `immunity protect --worker`를 실행하세요.

신뢰하는 표준 입출력 MCP 서버는 클라이언트의 서버 명령을 `immunity --home SITE protect --mcp SERVER -- COMMAND ARGUMENTS`로 바꿉니다. `SITE`에는 실제 홈의 절대 경로를 넣고 각 인자를 따로 전달하세요. 서버 인증은 별도로 준비합니다. 작업자 없이 기존 프록시만 쓸 때는 `mcp-proxy --name SERVER -- COMMAND ARGUMENTS`를 유지합니다. `immunity mcp pins`에서 도구 변경을 검토한 후 승인하세요. [에이전트 연결](deployment.md#ai-agents) · [MCP 옵션](cli.ko.md#mcp-proxy)

## 모델 연결

`immunity ai catalog`는 네트워크 호출 없이 설치된 도구를 확인합니다. 대화형 설정은 `immunity ai setup`으로 시작합니다. 전송 모드는 설치 환경 전체에 적용됩니다. `off`는 모델 호출 중지, `local`은 숫자로 된 루프백 주소만 허용, `routed`는 명시적으로 등록한 CLI와 외부 경로 허용입니다. 로컬 서버가 요청을 다른 곳으로 보낼 수 있으니 서버 설정도 확인하세요. 마법사의 역할 5는 사건·권고·연구를 함께 허용합니다. 연구만 필요하면 2를 선택하세요. [자동 감시](watch.ko.md)에서 AI를 사용하려면 연구 경로와 예산을 확인합니다.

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

Codex, Gemini CLI, Antigravity는 서비스 계정의 로그인 상태를 사용합니다. Claude Code 자동 호출에는 전용 키를 등록합니다. 기본 참조는 `env:IMMUNITY_CLAUDE_CLI_API_KEY`입니다. [인증 정보 보관 방법](ai-gateway.ko.md)을 확인하세요.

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

작업자를 재시작합니다. 프록시와 인가 서비스는 기본적으로 작업자를 함께 시작합니다. 미들웨어나 훅만 사용한다면 같은 홈을 지정해 `immunity protect --worker`을 실행합니다. 답글과 이모지 반응은 주기적으로 조회합니다. [Slack·Discord 기본 버튼](channels.md#optional-native-slack-and-discord-buttons)은 서명된 콜백을 따로 설정합니다. `review-buttons`와 `authz`는 기본 포트가 모두 9191이므로 함께 실행할 때는 포트를 구분하세요. `protect`로 이미 실행한 작업자는 중복 실행하지 않습니다. 승인자를 지정한 채널의 요청은 해당 채널에서 결정합니다.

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
| 최근 실제 판정 | `immunity status --json` | [연결 확인](cli.ko.md#protect) |
| 작업자 상태 | `immunity defender status` | [예약 작업](defender.md) |
| 사건 조사 | `immunity incidents ID` | [타임라인 화면](assets/screen-incident.png) |
| 학습한 규칙 | `immunity antibody list` | [적용 범위와 폐기](rules.md#lifecycle) |
| 정상 업무 충돌 | `immunity check-normal` | [정상 요청 등록](deployment.md#requests-that-must-keep-working) |
| 복제본 대조 | `immunity arena --surface league --replica-only` | [복제 범위와 한계](arena-league.ko.md) |
| 학습 이력 | `immunity evolve --lineage` · `immunity dream` | [학습기](hyperagents.ko.md) · [메모리](memory.ko.md) |
| 운영 결과 | `immunity outcomes --days 30 --daily` | [관측 누락](cli.ko.md#outcomes) |
| 업데이트 및 패치 | `immunity update list` · `immunity patch list` | [보안 권고](deployment.md#security-updates) · [패치](deployment.md#code-fixes) |
| 애플리케이션의 약점 | `immunity spots` · `immunity spots repair` | [약점 목록](cli.ko.md#spots) |
| 다른 서비스의 경험 | `immunity experience` | [첫 공격 전에 규칙 쓰기](cli.ko.md#experience) · [시험 결과](experience.ko.md) |
| 응답의 소유자 확인 | `immunity owners` | [명령](cli.ko.md#owners) · [동작 방식](owners.md)(영문) |
| 권고·가상 패치 | `immunity watch status` · `immunity virtual status NAME` | [권고 수집](watch.ko.md) · [시범 적용과 회수](virtual-patching.ko.md) |
| 미탐·장기 징후 | `immunity adapt status NAME` | [미탐 검증](gaps.ko.md) · [보완 경보](adapt.ko.md) · [잠복 징후](persistence.ko.md) |
| 격리 업데이트 | `immunity respond status NAME` | [승인과 복구](response.ko.md) |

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

[논문 13편과 제품 검증 범위](research-evidence.ko.md)에서 설계 근거와 합성 검사 결과를 구분합니다. [벤치마크 범위](../benchmarks/README.md), [HTTP·에이전트 대조 연구](../benchmarks/external/README.md), [성능 측정 조건](performance.md)을 확인하세요. [오프라인 검토 명령](cli.ko.md#오프라인-검토)은 입력한 기록을 사용하며 운영 트래픽을 차단하지 않습니다.

[네트워크](network-queue.ko.md) · [사건 순위](incident-priority.ko.md) · [판정 지연](review-cycle.ko.md) · [인증·접촉](access-relations.ko.md) · [업무 기록](workday-review.ko.md) · [연구 자원 배분](research-lab.ko.md) · [예측](hypotheses.ko.md)

[아키텍처](architecture.md) · [코드 안내](internals.md) · [취약점 신고](../SECURITY.md) · [기여하기](../CONTRIBUTING.md) · [변경 이력](../CHANGELOG.md)

<p align="center">
  <img src="docs/assets/hero.svg" width="100%" alt="Dynamic Immunity · 웹 서비스와 AI 에이전트, 기업 시스템을 위한 실시간 방어">
</p>

<p align="center">
  <a href="https://github.com/dkssudgo112/dynamic-immunity/actions/workflows/ci.yml"><img src="https://github.com/dkssudgo112/dynamic-immunity/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI on main"></a>
  <a href="https://github.com/dkssudgo112/dynamic-immunity/releases/tag/v0.1.0"><img src="https://img.shields.io/badge/release-v0.1.0%20pre--release-d29922" alt="v0.1.0 pre-release"></a>
  <a href="pyproject.toml"><img src="https://img.shields.io/badge/python-3.10%2B-39c5cf" alt="Python 3.10+"></a>
  <a href="docs/README.ko.md#설치"><img src="https://img.shields.io/badge/platform-Linux%20%C2%B7%20macOS%20%C2%B7%20Windows-64748b" alt="Linux, macOS, Windows"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache%202.0-3fb950" alt="Apache 2.0"></a>
</p>

<p align="center">
  <a href="README.md">English</a> · <b>한국어</b>
  &nbsp;&nbsp;|&nbsp;&nbsp;
  <a href="#빠른-시작"><b>빠른&nbsp;시작</b></a> · <a href="docs/README.ko.md"><b>사용&nbsp;설명서</b></a> · <a href="docs/cli.ko.md"><b>CLI</b></a> · <a href="#ai-연동"><b>AI</b></a> · <a href="#알림과-승인"><b>메신저</b></a> · <a href="#아키텍처"><b>아키텍처</b></a> · <a href="CHANGELOG.md"><b>변경&nbsp;이력</b></a>
</p>

# Dynamic Immunity

**Dynamic Immunity는 웹 서비스, AI 에이전트, 기업 업무 시스템에 연결하는 오픈소스 AI 보안 엔진입니다.** 연결한 지점에서 로컬 규칙으로 위험한 작업을 막습니다. AI는 백그라운드에서 기존 방어가 놓친 위험을 분석하고 보완책을 제안합니다. 새 가상 패치는 독립 검사와 관리자 승인을 거쳐 적용합니다.

<p align="center">
  <a href="https://github.com/dkssudgo112/dynamic-immunity/releases/download/v0.1.0/dynamic-immunity-0.1.0-ko.mp4">
    <picture>
      <source media="(prefers-reduced-motion: reduce)" srcset="docs/assets/demo.ko.jpg">
      <img src="docs/assets/demo.ko.webp" width="100%" alt="Dynamic Immunity 12초 미리보기 · AI가 고른 가상 패치, 독립 검사, 주문 조회와 내보내기 판정">
    </picture>
  </a>
  <br>
  <a href="https://github.com/dkssudgo112/dynamic-immunity/releases/download/v0.1.0/dynamic-immunity-0.1.0-ko.mp4"><b>▶ 60초 데모 다운로드</b></a> · <sub>MP4 · 1080p · 63 MB · 한국어 AI 내레이션·자막</sub>
</p>

## 내 서비스에 연결하기

직접 관리하는 HTTP 서비스가 같은 호스트의 8000번 포트에서 실행 중이라면, Python 3.10 이상 가상 환경에서 이 버전의 소스 폴더로 이동한 뒤 실행하세요. 원본 서비스에 유인 경로 확인용 GET 요청을 보냅니다.

```sh
python -m pip install .
immunity --home "$HOME/.immunity-site" protect --ai --upstream http://127.0.0.1:8000
```

처음 한 번 모델과 전송 범위, 역할, 비용 한도를 지정합니다. 새 홈에서 `--ai`를 생략하면 외부 모델 없이 로컬 규칙으로 차단합니다. **앞단 요청을 `127.0.0.1:8080`으로 보내고 원본 직접 접근을 제한하세요.** 정상 요청을 보낸 뒤 다른 터미널에서 최근 판정 시각과 작업자 상태를 확인합니다.

```sh
immunity --home "$HOME/.immunity-site" status
```

프록시가 열려 있어도 요청이 그 경로를 거쳐야 보호됩니다. 기존 보안 도구, 권고 감시, 데이터베이스 검사는 각 연동 지점을 등록하세요.

[프록시·MCP·기존 업무 시스템 연결](docs/cli.ko.md#protect) · [논문 13편과 제품 검증 범위](docs/research-evidence.ko.md) · [공식 업데이트 전 임시 보호](docs/virtual-patching.ko.md)

## 기존 보안 도구와 함께 사용하기

[미탐 분석과 규칙 검증](docs/gaps.ko.md)은 기존 제품의 판정과 사후 검토를 대조합니다. 아래 예제는 합성 자료를 사용하며 모델 호출이나 차단이 없습니다. 실제 모델을 쓰려면 연구 역할과 예산을 설정한 뒤 `--ai`를 사용하세요.

```sh
immunity --version
immunity gaps demo example
immunity gaps audit example/train
immunity gaps propose example/train --local --out local.json
immunity gaps verify example/train example/check --candidate local.json --html review.html
```

## 보완 경보를 승인하고 개선하기

[보완 경보](docs/adapt.ko.md)는 소스가 있으면 Claude 보안 리뷰나 기존 자체 검토에서 확인한 파일을 운영 신호와 연결합니다. 소스가 없으면 운영 기록과 사후 판정만 사용합니다. 다음 규칙이 기존 정탐을 보존하면서 미탐이나 오탐을 줄이는지 별도 자료에서 확인한 뒤, 관리자 승인을 받아 경보에 적용합니다.

아래는 외부 호출 없이 승인 대기까지 진행하는 예제입니다. 소스 검토 예제는 새 디렉터리에서 `--mode source`로 실행합니다.

```sh
immunity adapt demo example-runtime --mode runtime
immunity --home example-runtime adapt learn reports
immunity --home example-runtime adapt status reports
```

## 장기 잠복 침투에 대비하기

[장기 사건과 현장 보호](docs/persistence.ko.md)는 몇 달에 걸친 인증·호스트·데이터 접근을 연결합니다. 승인된 목록에 없던 인증 수단이나 권한이 계속 확인되면 담당자에게 알립니다. 다른 구역의 최신 근거와 별도로 승인·서명된 정책이 있을 때만 해당 계정의 지정 작업을 일시 제한할 수 있습니다.

```sh
immunity adapt demo history-lab --mode runtime --long-term
immunity --home history-lab adapt learn reports
```

## 정식 업데이트 전 가상 패치

[가상 패치](docs/virtual-patching.ko.md)는 운영 버전과 권고를 대조하고, 소스가 있는 환경에서는 고정한 코드 검토도 확인합니다. 독립 검증과 관리자 승인 후 웹 요청, 도구 호출, SQLite 또는 연결한 업무 작업에 임시 제한을 적용합니다. 오탐이나 장애가 확인되면 철회하며, 정식 업데이트가 검증되면 회수합니다. 기존 CVE 초안은 관찰 전용으로 바뀌므로 전환 전에 보호 계획을 확인하세요.

영상에 나온 웹 서비스와 같은 방식으로, 여러 위험을 한 번에 검증할 수 있습니다. 아래 명령은 격리된 웹 시연을 실행하고, 별도 데이터베이스 실습용으로 두 개의 제한 대상 열과 정상 조회 사례를 만듭니다.

```sh
immunity demo cve
immunity virtual demo db-lab --mode runtime --target database.read --grouped
```

## 보안 속보에서 업데이트까지

[권고 자동 감시](docs/watch.ko.md)를 설정하면 작업자가 기본 5분마다 권고 식별자를 등록 자산과 대조합니다. 기사 원문은 가상 패치를 선택하는 모델에 전달하지 않습니다. 독립 검증자가 확인한 근거가 있어야 가상 패치와 정식 업데이트를 각각 심사할 수 있습니다.

배포 버전, 노출 여부, 기존 도구의 탐지 기록과 가능한 경우 코드 검토까지 연결합니다. [긴급 업데이트](docs/response.ko.md)는 등록된 배포물을 격리 시험하고 승인을 요청합니다. 배포 직후 검사에 실패하면 이전 버전으로 복구를 시도하고 결과를 확인합니다. 아래 합성 예제는 승인 요청까지만 진행합니다.

```sh
immunity respond demo sample
immunity --home sample respond prepare orders --news sample/news.txt
immunity --home sample respond status orders --html review-update.html
```

## 빠른 시작

직접 관리하는 서버 없이도 대시보드에서 격리된 사건 처리 과정을 체험할 수 있습니다. Python 3.10 이상 가상 환경에 [사전 릴리스 0.1.0](https://github.com/dkssudgo112/dynamic-immunity/releases/tag/v0.1.0)을 설치하세요. 이 버전의 소스 폴더에서는 설치 명령 대신 `python -m pip install .`을 쓰세요. 이미 설치했다면 첫 줄은 생략합니다.

테스트 앱과 프록시는 임시 환경에서 실행됩니다. 미리 준비한 모델 응답을 사용하므로 API 키가 필요 없습니다.

```sh
python -m pip install https://github.com/dkssudgo112/dynamic-immunity/archive/refs/tags/v0.1.0.zip
immunity demo dashboard
```

[로컬 대시보드](http://127.0.0.1:9190)를 열고 터미널에 표시된 일회용 코드를 5분 안에 입력하세요. Ctrl+C로 종료하면 임시 데이터가 정리됩니다.

[Linux·macOS·Windows 설치](docs/README.ko.md#설치) · [선택 패키지](docs/README.ko.md#선택-패키지) · [Rust Edge 빌드](docs/edge.md) · [모델 연결](docs/ai-gateway.ko.md)

## 배포와 연동

**기존 설치 전환**  [Claude Code 훅을 다시 등록](docs/cli.ko.md#install-hooks)하고, Traefik과 Envoy에서는 [프록시 종류](docs/cli.ko.md#authz)를 지정하세요. [대시보드](docs/cli.ko.md#dashboard)는 터미널 일회용 코드로 로그인합니다. Fleet은 응답 인증을 위해 허브부터 업데이트하세요.

### 관찰 전용으로 평가하기

정상 업무에 미치는 영향을 먼저 확인하려면 실습 전용 홈을 사용하세요. 아래 명령은 해당 홈의 모델 호출과 엔진 차단을 끕니다. 프록시의 형식 검사는 유지됩니다.

```sh
immunity --home "$HOME/.immunity-observe" init --mode observe --no-ai
immunity --home "$HOME/.immunity-observe" status
```

이 관찰용 프록시는 8081번을 사용합니다. 시작할 때 원본 서비스에 유인 경로 확인용 GET 요청을 보냅니다.

```sh
immunity --home "$HOME/.immunity-observe" proxy --upstream http://127.0.0.1:8000 --listen 127.0.0.1:8081 --dashboard 9190
```

기존 프록시에 연결할 때는 `immunity authz --print-nginx`로 nginx 설정을, Claude Code에는 `immunity --home "$HOME/.immunity-site" install-hooks`로 훅 설정을 미리 봅니다. 두 명령 모두 설정 파일을 직접 변경하지 않습니다.

감사 로그를 연결하면 이미 발생한 작업을 조사할 수 있습니다. 작업을 막으려면 실행 전에 판정을 받을 수 있는 프록시, 훅 또는 권한 검사 지점에 연결해야 합니다.

| 대상 | 연결 방식과 설정 문서 |
|---|---|
| 웹 서비스·API | Python·Rust 리버스 프록시, nginx 인가 요청, ASGI·WSGI<br>[서버 배포](docs/deployment.md#servers) · [WAF 비교](docs/waf.ko.md) |
| AI 에이전트 | Claude Code 훅, 표준 입출력 방식의 MCP 프록시, 도구 정의 변경 검토<br>[에이전트 설정](docs/deployment.md#ai-agents) · [권한 관리](docs/ai-gateway.ko.md) |
| DB·캐시 | PostgreSQL, MySQL, SQLite, Redis, Valkey, Memcached<br>[접속 관리](docs/databases.ko.md) · [명령 검사](docs/stream-commands.ko.md) · [쓰기 보호](docs/write-protection.ko.md) |
| 개발 인프라 | Git, Gerrit, Jenkins, Kubernetes, Envoy<br>[제품 훅](docs/extensions.ko.md) · [작업 승인](docs/catalogs.ko.md) · [서비스 메시](docs/mesh.ko.md) |
| 원격 접속 | Guacamole, 로그인 세션, QEMU, libvirt<br>[원격 데스크톱](docs/guacamole.ko.md) · [세션](docs/sessions.ko.md) · [가상 머신](docs/virtualization.ko.md) |
| 자산 관리·관측 | 서명된 자산 명부, 호스트 감사, OpenTelemetry, 작업별 검사 이력<br>[명부](docs/inventory.ko.md) · [텔레메트리](docs/telemetry.ko.md) · [검사 범위](docs/connecting-products.ko.md) |

[새 제품 등록](docs/onboarding.ko.md) · [온보딩 명령어](docs/cli-onboard.ko.md) · [기업 정책 명령어](docs/cli-control.ko.md) · [여러 서버에 배포](docs/fleet.md)

## 운영

CLI와 대시보드는 같은 로컬 저장소를 읽습니다. 접속자 상태와 사건별 판정 근거를 확인하고, 운영 엔진과 복제본이 같은 입력에 같은 결정을 내리는지 비교할 수 있습니다.

<p align="center">
  <a href="docs/assets/dashboard-full.png"><img src="docs/assets/dashboard.png" width="100%" alt="Dynamic Immunity 0.1.0 대시보드에 표시된 접속자와 에이전트 세션 상태, 사건 목록, Defender의 조치 내역"></a>
  <br><sub><b>운영 대시보드</b> · 로컬 데모 데이터 · <a href="docs/assets/dashboard-full.png">사건 타임라인을 포함한 전체 화면</a></sub>
</p>

[![immunity status, antibody list, Arena League 복제본 검사 실행 결과](docs/assets/screen-cli.png)](docs/assets/screen-cli.png)

## AI 연동

Defender는 CLI, 로컬 추론 서버, 외부 API를 지원합니다. 첫 연결 때 지정한 서비스 계정과 설치 홈을 사용하세요. 이미 프로필을 만들었다면 `ai setup`은 생략합니다.

```sh
immunity --home "$HOME/.immunity-site" ai catalog
immunity --home "$HOME/.immunity-site" ai setup
immunity --home "$HOME/.immunity-site" ai status
```

| 연결 | 모드와 지원 도구 |
|---|---|
| **CLI** | `routed` · Codex, Claude Code, Gemini CLI, Antigravity(`agy`) |
| **로컬** | `local` · Ollama, LM Studio, vLLM, llama.cpp, LocalAI, MLX |
| **API** | `routed` · OpenAI, Anthropic, Google, Azure, Vertex AI, Bedrock, LiteLLM, 사용자 지정 엔드포인트 |

Codex·Gemini·`agy`는 서비스 계정의 CLI 로그인을 사용합니다. Claude Code 자동 호출에는 전용 키를 등록합니다. 기본 환경 변수는 `IMMUNITY_CLAUDE_CLI_API_KEY`입니다. 로컬 서버는 숫자 루프백 주소를, 원격 API는 허용한 인증 정보 위치를 지정합니다.

사건 조사, 권고 분석, 연구까지 맡기려면 설정 화면에서 역할 5를 선택합니다. 알림(`notify`), 규칙 제안(`propose`), 격리(`contain`) 권한은 따로 지정합니다. 한도를 저장한 후 작업자를 재시작하세요. `PROFILE`을 등록한 프로필 이름으로 바꾸세요. 실제 호출 시험에는 비용이 들 수 있습니다.

```sh
immunity --home "$HOME/.immunity-site" ai test PROFILE
immunity --home "$HOME/.immunity-site" ai usage --days 7
```

[Claude Code 훅](docs/deployment.md#claude-code)은 에이전트의 도구 호출을 검사합니다. Claude CLI 프로필은 Defender가 모델에 분석을 요청할 때 사용합니다. 두 기능은 따로 설정할 수 있습니다.

[CLI·로컬·API 등록 명령](docs/README.ko.md#명령으로-등록하기) · [AI Gateway](docs/ai-gateway.ko.md) · [프로필 옵션](docs/cli.ko.md#ai-add) · [지원 모델과 도구](src/dynamic_immunity/defender/catalog.py)

## 알림과 승인

담당자는 대시보드, CLI 또는 메신저에서 검토할 내용과 근거를 확인합니다. 채널 승인자가 지정된 요청은 해당 채널에서 결정하세요.

1. [Slack](docs/channels.md#slack), [Discord](docs/channels.md#discord), [Telegram](docs/channels.md#telegram) 중 사용할 서비스에 봇을 만듭니다. 작업자 환경에 각각 `IMMUNITY_SLACK_TOKEN`, `IMMUNITY_DISCORD_TOKEN`, `IMMUNITY_TELEGRAM_TOKEN` 중 필요한 변수만 설정합니다.
2. `~/.immunity-site/config.json`의 기존 설정에 사용할 채널만 추가합니다. 아래 자리표시자를 실제 채널·사용자 ID로 바꿉니다. 알림만 받으려면 `"approvers": []`로 둡니다.
3. 작업자를 재시작합니다. `protect`와 함께 실행 중이면 별도 작업자가 필요 없습니다. 대기 목록은 `immunity --home "$HOME/.immunity-site" approvals list`로 확인합니다.

```json
{
  "outbox": {
    "channels": {
      "slack":    {"type": "slack",    "channel": "CHANNEL_ID", "approvers": ["MEMBER_ID"]},
      "discord":  {"type": "discord",  "channel": "CHANNEL_ID", "approvers": ["USER_ID"]},
      "telegram": {"type": "telegram", "chat": "CHAT_ID",       "approvers": ["USER_ID"]}
    }
  }
}
```

담당자는 원본 요청에 `info`, `analyze`, `research`로 답해 근거를 확인하거나 추가 분석을 요청할 수 있습니다. 승인권자는 `approve ID` 또는 `deny ID`로 결정합니다. 기본 기한은 30분이며, 거절하거나 기한이 지나면 실행되지 않습니다. 모델에는 승인 권한이 없습니다.

[담당자 승인 흐름도](docs/README.ko.md#담당자-검토와-승인) · [메신저 권한과 버튼](docs/channels.md) · [승인 전 질문과 재검토](docs/review-questions.ko.md) · [알림 전용 웹훅](docs/channels.md#webhook) · [업데이트](docs/deployment.md#security-updates) · [코드 패치](docs/deployment.md#code-fixes)

## 실행 화면

<table>
  <tr>
    <td width="54%" valign="top">
      <a href="docs/assets/screen-live-defender.png"><img src="docs/assets/screen-live-defender.png" width="100%" alt="Claude CLI를 연결해 실행한 Defender"></a>
      <p align="center"><sub><b>Defender 실측</b> · Claude CLI와 로컬 테스트 서버</sub></p>
    </td>
    <td width="46%" valign="top">
      <a href="docs/assets/screen-claude-code-hook.png"><img src="docs/assets/screen-claude-code-hook.png" width="100%" alt="Claude Code 세션에서 도구 실행 전 훅이 내린 판정"></a>
      <p align="center"><sub><b>Claude Code</b> · <code>PreToolUse</code></sub></p>
      <a href="docs/assets/screen-incident.png"><img src="docs/assets/screen-incident.png" width="100%" alt="사건별 타임라인과 조치 기록"></a>
      <p align="center"><sub><b>사건 타임라인</b> · <code>immunity incidents &lt;id&gt;</code></sub></p>
    </td>
  </tr>
</table>

대시보드와 명령 화면은 0.1.0의 격리된 실습 기록입니다. Defender와 Claude Code는 이전 실제 모델 세션에서 촬영한 연동 예시입니다. 이미지를 누르면 원본 크기로 볼 수 있습니다.

## 아키텍처

HTTP 요청은 Python 또는 Rust로 판정합니다. 언어 모델의 응답을 기다리지 않습니다.

[![현장 판정, Defender, CLI·API 모델 연동, 메신저와 대시보드의 담당자 검토, 격리된 실험 환경](docs/assets/architecture.ko.svg)](docs/assets/architecture.ko.svg)

[크게 보기](docs/assets/architecture.ko.svg) · [실시간 판정](docs/assets/runtime.ko.svg) · [AI Gateway](docs/assets/ai-gateway.ko.svg) · [기업 정책 배포](docs/assets/enterprise.ko.svg) · [구성 요소와 코드](docs/architecture.md)

### 규칙과 정책 배포

- **웹·에이전트 규칙**은 접속자와 세션별 위험도를 반영합니다. Defender는 특정 접속자를 일시적으로 제한할 수 있습니다. 새 규칙은 [재현과 관찰](docs/rules.md#lifecycle)을 거치며, 정상 업무와 충돌하면 적용 범위를 좁히거나 폐기합니다.
- **기업 정책**은 현장에서 인증한 신호와 설치된 정책을 함께 사용합니다. 전체 배포에 앞서 [독립 검증, 승인 서명과 시범 배포](docs/enterprise.ko.md)를 거칩니다. DI를 통과한 작업도 제품 자체의 권한 검사를 받습니다.
- **모델 권한**은 [AI Gateway](docs/ai-gateway.ko.md)에서 관리합니다. 사건 정보를 볼 모델, 규칙을 제안하거나 격리를 요청할 모델을 지정합니다. 로컬 규칙과 내장 학습기는 오프라인에서도 동작합니다.

### 지속적인 학습

[Drill](docs/rules.md#the-drill)은 과거 사건을 변형해 재현합니다. [Arena League](docs/arena-league.ko.md)는 운영 정책과 복제본의 판정을 대조하고 가상 업무를 시험합니다. [Memory Dreaming](docs/dreaming.ko.md)은 반복해서 놓친 사례와 이후의 결과를 바탕으로 다음 실험의 우선순위를 정합니다.

모델에 [연구 역할](docs/defender.md#model-authored-research)을 할당하면 규칙을 찾는 학습기(`learn`)와 다음 실험을 고르는 절차(`revise`)의 변경을 제안할 수 있습니다. [평가기](docs/architecture.md#learning-algorithms)는 새로운 사례와 이전에 맞힌 사례를 모두 검사합니다. 채택된 학습기가 제안한 규칙도 개별 검증을 거칩니다.

## 검증 결과

[HTTP 성능](docs/performance.md) · [WAF와 CRS](docs/waf.ko.md) · [AgentDojo](benchmarks/external/DISCOVERY.md) · [기업 시스템 검증](docs/enterprise.ko.md) · [오프라인 검토 연구](docs/README.ko.md#평가와-연구)

[가상 패치 합성 검사](docs/research-evidence.ko.md)에서 위험 요청 4건을 모두 식별했고 정상 2건은 허용했습니다. 격리된 프록시에서는 승인 후 전체·보관 주문 내보내기가 차단됐고 내 주문 조회는 유지됐습니다. 이 작은 예제로 현장 오탐률을 추정할 수 없습니다. [외부 자료 검증](docs/hyperagents.ko.md#실제-모델과-두-시간-구간의-비교)에서는 기존 방어와 중복되는 탐지와 새 오탐도 집계합니다. 낯선 환경에서 학습법이 반복적으로 우위를 보이는지는 미입증입니다.

## 보안과 개인정보

- `~/.immunity-site/`의 접근 권한을 제한하세요. 관찰 모드에서도 요청 일부, 정상 트래픽 표본과 도구 인자가 저장될 수 있습니다. 외부 모델 연결 전에 [저장 항목과 전송 범위](docs/safety.md)를 확인하세요.
- 프록시와 미들웨어는 본문 앞부분을 최대 64 KiB까지 검사합니다. 외부 인가 경로에서는 메타데이터만 확인합니다. 배포 전 [검사 범위](docs/deployment.md#what-is-read-of-a-body)와 [과부하 처리](docs/deployment.md#when-there-is-more-traffic-than-the-guard-can-judge)를 확인하세요.
- 취약점은 [비공개 신고 절차](SECURITY.md)를 이용해 주세요. 보호 대상과 한계는 [위협 모델](docs/threat-model.md)에 정리했습니다.

## 기여하기

[기여 가이드](CONTRIBUTING.md)에서 로컬 테스트와 규칙 검토 방법을, [코드 안내](docs/internals.md)에서 구현 위치를 확인할 수 있습니다. 일반 버그 제보와 기능 요청은 [GitHub Issues](https://github.com/dkssudgo112/dynamic-immunity/issues)를 이용해 주세요.

## 라이선스

[Apache License 2.0](LICENSE) · [제3자 고지](NOTICE) · 선택형 [Linux 드라이버](drivers/linux/README.md)는 [GPL-2.0-only](drivers/linux/COPYING) 적용

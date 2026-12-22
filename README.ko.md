<p align="center">
  <img src="docs/assets/hero.svg" width="100%" alt="Dynamic Immunity · 웹 서비스와 AI 에이전트, 기업 시스템을 위한 실시간 방어">
</p>

<p align="center">
  <a href="https://github.com/dkssudgo112/dynamic-immunity/actions/workflows/ci.yml"><img src="https://github.com/dkssudgo112/dynamic-immunity/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI on main"></a>
  <a href="https://github.com/dkssudgo112/dynamic-immunity/releases/tag/v0.2.0"><img src="https://img.shields.io/badge/release-v0.2.0%20pre--release-d29922" alt="v0.2.0 pre-release"></a>
  <a href="pyproject.toml"><img src="https://img.shields.io/badge/python-3.10%2B-39c5cf" alt="Python 3.10+"></a>
  <a href="docs/README.ko.md#설치"><img src="https://img.shields.io/badge/platform-Linux%20%C2%B7%20macOS%20%C2%B7%20Windows-64748b" alt="Linux, macOS, Windows"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache%202.0-3fb950" alt="Apache 2.0"></a>
</p>

<p align="center">
  <a href="README.md">English</a> · <b>한국어</b>
  &nbsp;&nbsp;|&nbsp;&nbsp;
  <a href="#빠른-시작"><b>빠른&nbsp;시작</b></a> · <a href="docs/README.ko.md"><b>사용&nbsp;설명서</b></a> · <a href="docs/cli.ko.md"><b>CLI</b></a> · <a href="docs/README.ko.md#연동-문서"><b>전체&nbsp;연동</b></a> · <a href="#ai-연동"><b>AI</b></a> · <a href="#알림과-승인"><b>메신저</b></a> · <a href="#아키텍처"><b>아키텍처</b></a> · <a href="CHANGELOG.md"><b>변경&nbsp;이력</b></a>
</p>

# Dynamic Immunity

Dynamic Immunity는 공격을 실시간으로 막고 새로운 방어 규칙을 스스로 찾아내는 오픈소스 AI 보안 엔진입니다. 웹 서비스와 AI 에이전트, 데이터베이스, 기업 업무 시스템에 연결해 씁니다.

AI는 놓친 공격과 잘못 차단한 요청을 살펴보고 새 규칙을 제안합니다. 공격이 없는 동안에도 지난 사건을 재현해 새 규칙을 시험합니다. 기존에 잡아내던 공격을 놓치거나 정상 업무를 막는지도 확인합니다. 연구 기능을 켜면 AI가 [규칙을 만드는 방법](#지속적인-학습)까지 바꿔 보고, 학습에 쓰지 않은 사례로 기존 방식과 성능을 비교합니다.

<p align="center">
  <a href="https://github.com/dkssudgo112/dynamic-immunity/releases/download/v0.1.0/dynamic-immunity-0.1.0-ko.mp4">
    <picture>
      <source media="(prefers-reduced-motion: reduce)" srcset="docs/assets/demo.ko.jpg">
      <img src="docs/assets/demo.ko.webp" width="100%" alt="Dynamic Immunity 프로젝트 소개 미리보기 · 운영 대시보드, 실시간 검사, 격리 훈련과 새 규칙 검증">
    </picture>
  </a>
  <br>
  <a href="https://github.com/dkssudgo112/dynamic-immunity/releases/download/v0.1.0/dynamic-immunity-0.1.0-ko.mp4"><b>▶ 프로젝트 소개 영상 다운로드</b></a> · <sub>60초 · MP4 · 1080p · 한국어 AI 내레이션과 자막</sub>
</p>

## 빠른 시작

대시보드에서 어떤 요청을 왜 막았는지 확인하고 AI가 제안한 규칙을 살펴보세요. 데모는 임시 서버와 미리 준비한 모델 응답을 사용합니다. API 키는 필요 없습니다.

Python 3.10 이상 가상 환경에서 다음 두 명령을 실행하세요. 이미 설치했다면 두 번째 명령만 실행합니다.

```sh
python -m pip install https://github.com/dkssudgo112/dynamic-immunity/archive/refs/tags/v0.2.0.zip
immunity demo dashboard
```

위 명령은 경량판을 설치합니다. Coraza를 포함한 웹판은 [0.2.0 배포 파일](https://github.com/dkssudgo112/dynamic-immunity/releases/tag/v0.2.0)에서 운영체제와 CPU에 맞는 `1web` 휠을 선택하세요. [설치와 검증](docs/waf.ko.md)

[로컬 대시보드](http://127.0.0.1:9190)를 열고 터미널에 표시된 일회용 코드를 5분 안에 입력하세요. Ctrl+C로 종료하면 임시 데이터가 정리됩니다.

[Linux·macOS·Windows 설치](docs/README.ko.md#설치) · [선택 패키지](docs/README.ko.md#선택-패키지) · [Rust Edge 빌드](docs/edge.md) · [모델 연결](docs/ai-gateway.ko.md)

## 배포와 연동

[웹 배포판](docs/waf.ko.md)은 Coraza와 OWASP CRS를 포함합니다. 새 홈에서는 WAF가 관찰하고, 검증과 담당자 승인 후 재시작하면 차단합니다. 기존 설치는 설정을 유지합니다. `--waf off`는 해당 실행에서 WAF만 끕니다.

웹 서비스에는 앞단에 프록시를 두고, AI 에이전트에는 도구 호출 전에 실행되는 훅을 연결합니다. 데이터베이스나 사내 시스템에서도 위험한 작업을 막으려면 실행 전에 검사할 수 있어야 합니다. 감사 로그만 연결한 경우에는 이미 끝난 작업을 조사할 수 있습니다.

같은 서버의 8000번 포트에서 웹 서비스를 운영한다면 아래 명령으로 연결하세요. 처음 설치하면 차단 모드로 시작합니다. 정상 업무에 미치는 영향을 먼저 살피려면 [관찰 모드](docs/README.ko.md#차단-모드로-전환하기-전)를 선택하세요.

```sh
immunity --home "$HOME/.immunity-site" protect --ai --upstream http://127.0.0.1:8000
```

첫 실행 때 모델과 전송 범위, 권한, 예산을 정합니다. 프록시는 시작할 때 GET 요청을 보내 유인 경로가 기존 서비스와 겹치는지 확인합니다. 요청을 `127.0.0.1:8080`으로 보내고 원본에 직접 접근할 수 없도록 설정하세요. [연결 확인](docs/README.ko.md#http-연결) · [기존 설치 전환](docs/README.ko.md#기존-설치-전환)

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

| 운영 업무 | 관련 기능과 사용법 |
|---|---|
| 사건 조사와 방어 규칙 검토 | [사건 기록](docs/README.ko.md#운영-점검) · [방어 지식 그래프](docs/knowledge.ko.md) · [규칙의 적용 범위와 폐기](docs/rules.md#lifecycle) · [정상 업무 등록](docs/cli.ko.md#keep) |
| 기존 보안 솔루션과 연동 | [미탐 분석](docs/gaps.ko.md) · [소스 검토와 보완 경보](docs/adapt.ko.md) · [장기 잠복 징후](docs/persistence.ko.md) |
| 공격이 없는 동안 훈련 | [과거 공격 변형](docs/rules.md#the-drill) · [격리 훈련](docs/arena-league.ko.md) · [실패 기록 활용](docs/dreaming.ko.md) |
| 취약점 대응과 복구 | [권고 감시](docs/watch.ko.md) · [가상 패치](docs/virtual-patching.ko.md) · [업데이트 검증](docs/response.ko.md) · [복구](docs/recovery.ko.md) |
| 여러 시스템의 정책 관리 | [독립 검증과 서명](docs/enterprise.ko.md) · [시범 배포](docs/cli-control.ko.md) · [서버 간 공유](docs/fleet.md) |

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

요청과 도구 호출은 로컬 엔진이 실행 전에 검사합니다. AI Defender는 별도로 사건 기록을 분석합니다. 그래서 현장에서 위험한 작업을 막을 때 모델의 답을 기다릴 필요가 없습니다.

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

[외부 자료로 비교한 결과](docs/hyperagents.ko.md#실제-모델과-두-시간-구간의-비교)에는 새로 잡은 공격, 기존 방식에서만 잡은 공격, 정상 업무를 위험하다고 잘못 판단한 사례가 함께 나옵니다. 낯선 환경에서도 학습 방법을 바꿀 때마다 성능이 꾸준히 향상되는지는 아직 연구 중입니다. [참고 논문과 제품에서 직접 확인한 범위](docs/research-evidence.ko.md)

## 보안과 개인정보

- `~/.immunity-site/`의 접근 권한을 제한하세요. 관찰 모드에서도 요청 일부, 정상 트래픽 표본과 도구 인자가 저장될 수 있습니다. 외부 모델 연결 전에 [저장 항목과 전송 범위](docs/safety.md)를 확인하세요.
- 프록시와 미들웨어는 본문 앞부분을 최대 64 KiB까지 검사합니다. 외부 인가 경로에서는 메타데이터만 확인합니다. 배포 전 [검사 범위](docs/deployment.md#what-is-read-of-a-body)와 [과부하 처리](docs/deployment.md#when-there-is-more-traffic-than-the-guard-can-judge)를 확인하세요.
- 취약점은 [비공개 신고 절차](SECURITY.md)를 이용해 주세요. 보호 대상과 한계는 [위협 모델](docs/threat-model.md)에 정리했습니다.

## 기여하기

[기여 가이드](CONTRIBUTING.md)에서 로컬 테스트와 규칙 검토 방법을, [코드 안내](docs/internals.md)에서 구현 위치를 확인할 수 있습니다. 일반 버그 제보와 기능 요청은 [GitHub Issues](https://github.com/dkssudgo112/dynamic-immunity/issues)를 이용해 주세요.

## 라이선스

[Apache License 2.0](LICENSE) · [제3자 고지](NOTICE) · 선택형 [Linux 드라이버](drivers/linux/README.md)는 [GPL-2.0-only](drivers/linux/COPYING) 적용

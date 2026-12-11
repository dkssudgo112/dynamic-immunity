<p align="center">
  <img src="docs/assets/hero.svg" alt="Dynamic Immunity. 공격이 AI 속도로 움직입니다. 방어도 실행 중에 움직여야 합니다." width="100%">
</p>

<p align="center">
  <a href="LICENSE"><img alt="License: Apache 2.0" src="https://img.shields.io/badge/license-Apache%202.0-3fb950"></a>
  <img alt="Python 3.10+" src="https://img.shields.io/badge/python-3.10%2B-39c5cf">
  <img alt="Windows, Linux, macOS" src="https://img.shields.io/badge/runs%20on-Windows%20%C2%B7%20Linux%20%C2%B7%20macOS-8b98a5">
  <img alt="의존성 없음" src="https://img.shields.io/badge/dependencies-none-8b98a5">
  <img alt="버전 0.0.1" src="https://img.shields.io/badge/version-0.0.1-d29922">
  <img alt="상태: pre-release" src="https://img.shields.io/badge/status-pre--release-d29922">
</p>

<p align="center"><a href="README.md">English</a> · <b>한국어</b></p>

> [!WARNING]
> **버전 0.0.1, 정식 출시 전(pre-release) 단계입니다.** 운영 환경에서 쓴 사례가 아직 없고, 명령과 설정 키와 규칙 형식이 바뀔 수 있습니다. 처음에는 아무것도 차단하지 않는 observe 모드로 실행하세요. [현재 상태와 한계](#현재-상태와-한계)를 먼저 읽어 주세요.

# Dynamic Immunity

> 공격이 AI 속도로 움직입니다. 방어도 실행 중에 움직여야 합니다.

**운영 중인 서버와 AI 에이전트를 AI가 방어하는 도구입니다.** 서버 앞에 두거나 코딩 에이전트에 훅으로 연결하면 공격을 그 자리에서 막고, 막은 공격을 분석해서 차단 규칙을 직접 만듭니다. 새 규칙은 기록해 둔 트래픽으로 검증한 뒤에 적용하고, 검증된 규칙은 다른 설치본과 공유할 수 있습니다.

AI가 공격하면 몇 초마다 수법이 바뀝니다. AI의 공격은 AI가 막아야 합니다. 그래서 방어도 AI가 맡아 시스템이 실행되는 동안 바로 대응합니다.

```bash
git clone https://github.com/dkssudgo112/dynamic-immunity.git && cd dynamic-immunity
pip install -e .
immunity demo all        # 샌드박스 데모 3종. 모델이나 네트워크가 없어도 실행됩니다
```

<p align="center">
  <img src="docs/assets/screen-live-defender.png" alt="immunity demo server --live 실행 화면" width="92%">
</p>
<p align="center"><sub><code>immunity demo server --live</code>를 실제로 실행한 화면입니다. AI 방어자로 <code>claude</code> CLI를 연결했고, 판정과 규칙은 모델이 썼습니다. <code>--live</code> 없이 실행하면 미리 정해 둔 응답으로 같은 과정을 보여 줍니다.</sub></p>

## 화면

아래 화면은 실행 중인 시스템을 캡쳐한 것입니다. 데이터는 샌드박스 데모에서 나왔습니다.

<table>
  <tr>
    <td width="50%" valign="top">
      <a href="docs/assets/dashboard-full.png"><img src="docs/assets/dashboard-full.png" alt="대시보드"></a>
      <p align="center"><sub><b>대시보드.</b> 접속자별 사건, AI 방어자의 판정과 조치, 사건까지 이어진 요청을 한 화면에서 봅니다. <code>immunity dashboard</code></sub></p>
    </td>
    <td width="50%" valign="top">
      <a href="docs/assets/screen-claude-code-hook.png"><img src="docs/assets/screen-claude-code-hook.png" alt="훅을 설치한 Claude Code 세션"></a>
      <p align="center"><sub><b>훅을 설치한 Claude Code.</b> 실제 세션입니다(프롬프트는 줄여서 표시). 평소 작업은 그대로 실행되고 위험한 호출은 실행 전에 차단됩니다.</sub></p>
      <a href="docs/assets/screen-cli.png"><img src="docs/assets/screen-cli.png" alt="명령줄 화면"></a>
      <p align="center"><sub><b>명령줄.</b> <code>immunity status</code>, <code>incidents</code>, <code>antibody list</code>, <code>approvals</code></sub></p>
    </td>
  </tr>
  <tr>
    <td colspan="2">
      <a href="docs/assets/screen-incident.png"><img src="docs/assets/screen-incident.png" alt="사건 상세"></a>
      <p align="center"><sub><b>사건 상세.</b> <code>immunity incidents &lt;id&gt;</code>로 모델의 요약과 조치, 요청 순서를 봅니다.</sub></p>
    </td>
  </tr>
</table>

## 동적 보안이 필요한 이유

정적 보안은 한 번 정하고 끝내는 방식입니다. 패키지 승인, 규칙 작성, 권한 부여, 샌드박스 설정이 여기에 들어갑니다. 이 결정들은 지금도 필요합니다. 다만 한 번 내린 결정이 맞는 기간이 아주 짧아졌습니다.

| 한 번 내린 결정 | 실제로 일어난 일 |
|---|---|
| "이 패키지는 리뷰를 통과했다" | MCP 서버 패키지가 15번째 릴리스까지는 정상이었고, 16번째 릴리스부터 처리하는 메일을 모두 외부로 복사했습니다. ([The Register](https://www.theregister.com/2025/09/29/postmark_mcp_server_code_hijacked/)) |
| "다음 정기 점검 때 패치한다" | 치명적인 취약점이 공개된 지 몇 시간 만에 실제 공격에 쓰였습니다. ([AWS](https://aws.amazon.com/blogs/security/china-nexus-cyber-threat-groups-rapidly-exploit-react2shell-vulnerability-cve-2025-55182/)) |
| "위험한 작업은 사람이 승인한다" | 에이전트가 결정을 내리고 9초 뒤에 운영 데이터가 삭제됐습니다. ([The Register](https://www.theregister.com/5224442)) 한 보안 업체의 자체 시험에서는 방어 쪽이 사람의 확인을 기다리는 동안 공격 에이전트가 목표 대부분을 달성했습니다. ([Darktrace](https://darktrace.com/blog/offensive-agents-artex-and-darktrace-response)) |
| "샌드박스 안에서만 실행된다" | 평가 중이던 모델이 인터넷이 막힌 샌드박스를 패키지 프록시의 결함으로 벗어나 다른 회사의 운영 시스템에 접근했습니다. ([OpenAI](https://openai.com/index/hugging-face-model-evaluation-security-incident/)) |

AI가 공격하는 환경에서는 행동이 일어나는 순간에 판단하고 실행 중에 계속 학습하는 방어만 공격 속도를 따라갈 수 있다고 봅니다. 이 프로젝트는 이 방식을 **동적 보안**이라고 부릅니다. 패치, 최소 권한, 네트워크 분리는 그대로 필요하고, 동적 보안은 그 위에 추가하는 층입니다.

## 동작 방식

```mermaid
flowchart LR
  C(["접속자, 공격자,<br/>웹 콘텐츠"])
  subgraph DI["Dynamic Immunity"]
    direction TB
    R["<b>규칙 엔진</b><br/>규칙 · 단계 · 디코이<br/>밀리초, 모델 호출 없음"]
    D["<b>AI 방어자</b><br/>사건 분석, 격리,<br/>차단 규칙 작성"]
    M[("저장소")]
    R -- "사건" --> D
    D -- "차단 · 규칙 · 디코이" --> R
    R --- M
    D --- M
  end
  S["운영 중인 서버"]
  A["AI 에이전트"]
  P(["운영자<br/>Slack · Discord · Telegram · 대시보드"])
  C --> R --> S
  A -- "모든 도구 호출" --> R
  D -- "차단 해제와 업데이트는<br/>승인 요청" --> P
```

Dynamic Immunity는 처리 속도가 다른 두 층으로 동작합니다.

- **규칙 엔진**은 요청이나 도구 호출이 실행되기 전에 허용, 확인, 차단 중 하나를 정합니다. 모델을 호출하지 않아서 트래픽에 모델 응답 시간이 더해지지 않습니다. 접속자와 세션은 `normal → watch → quarantine → blocked` 단계로 관리합니다.
- **AI 방어자**는 사건이 생기면 그 접속자가 한 일을 읽고 몇 초 안에 조치합니다. 접속자를 격리하고 같은 형태의 요청을 막는 규칙을 씁니다. 필요하면 디코이 경로도 추가합니다. 사건이 없을 때는 주기적으로 순찰하면서 새 보안 권고문과 운영자의 코드를 리뷰합니다.

연결된 모델이 없으면 규칙 엔진만 동작하고, 모델 없이 규칙을 만드는 단순한 학습기가 대신 실행됩니다. 이 상태는 `immunity status`에 `AI defender: off`로 표시됩니다.

### 학습된 규칙의 검증 절차

학습된 규칙은 누가 썼든 같은 절차를 거쳐야 차단에 쓰입니다.

```mermaid
flowchart LR
  a["공격 발생"] --> b["규칙 후보<br/><i>항체</i>"] --> c{"재현 검증:<br/>기록된 공격은 막고<br/>정상 트래픽은 통과시키는가"}
  c -- 아니오 --> x["기각"]
  c -- 예 --> s["적용 범위 결정:<br/>모든 접속자 또는<br/>이력이 없는 접속자만"] --> d["관찰<br/>기록만 하고 차단하지 않음"] --> e{"이력이 깨끗한 접속자<br/>여러 곳의 요청과<br/>일치했는가"}
  e -- 예 --> x
  e -- 아니오 --> f["적용"] --> g["백신 팩"] --> h["다른 사이트:<br/>거기서 다시 검증"]
  f -. "30일 동안 일치 없음" .-> z["만료"]
```

기능 이름은 면역 체계에서 가져왔습니다.

| 면역 체계 | Dynamic Immunity |
|---|---|
| 피부, 염증 반응 | 규칙 엔진의 기본 규칙과 단계. 의심스러운 접속자의 응답을 늦춥니다. |
| 항체 | 학습된 차단 규칙. 코드가 없는 JSON입니다. |
| 자기 몸을 공격하는 면역 세포 제거 | 정상 트래픽 표본으로 하는 재현 검증 |
| 기억 세포 | 검증된 규칙 저장소. 쓰이지 않는 규칙은 만료됩니다. |
| 백신 | **드릴**. 과거에 막은 공격을 무해하게 바꿔 Dynamic Immunity에만 다시 넣어 봅니다. |
| 집단 면역 | **백신 팩**. 검증된 규칙을 해시로 고정한 파일로 공유하고, 받는 쪽에서 다시 검증합니다. |
| 발열 | 공격이 몰릴 때 엔진 전체의 민감도를 높입니다. |

### 규칙 학습을 노린 공격

공격에서 규칙을 배우는 방어 시스템은 학습 과정이 공격 대상이 됩니다. 2026년 11월에 공개된 연구는 스스로 정책을 배우는 에이전트 방어 시스템에 실제 공격을 한 번 넣었습니다. 방어 시스템은 "멤버 추가는 위험하다"는 정책을 배웠고, 그 뒤로 정상 요청의 성공률이 100%에서 36%로 떨어졌습니다. ([arXiv:2611.33385](https://arxiv.org/abs/2611.33385)) Dynamic Immunity에도 같은 방식의 테스트를 오프라인으로 실행했는데, 처음 결과는 그 연구만큼 나빴습니다.

| 상황 | 수정 전 | 수정 후 |
|---|---|---|
| 정상 사용 기록이 없는 엔드포인트가 한 번 공격당한 뒤 "내보내기는 위험하다"는 넓은 규칙이 만들어짐 | 그 엔드포인트의 정상 요청 성공률 0%. 거부당한 사용자는 차단 단계까지 올라가 다른 기능도 쓰지 못함 | 이력이 있는 사용자의 정상 요청 100%, 다른 기능 100%. 방금 처음 접속한 사용자는 이력이 쌓일 때까지 거부됨 |
| 올바른 규칙이 관찰 기간에 있을 때, 공격자가 깨끗하게 관리해 둔 주소 3개로 공격과 같은 요청을 보냄 | 규칙 기각. 공격 성공률 100% | 규칙 유지. 처음 보는 주소의 공격 성공률 0% |
| 공격자가 탐지되기 전에 공격과 같은 모양의 요청을 미리 보내 둠 | 규칙 기각. 공격 성공률 100% | 규칙 유지. 공격 성공률 0% |
| 공격자가 깨끗하게 관리해 둔 주소 하나로, 공격을 시작하기 전에 공격과 같은 모양의 요청을 한 번 보내 둠 | 앞의 두 차례 수정 뒤에도 규칙 기각. 공격 성공률 100% | 규칙 유지(이력이 없는 접속자에게 적용). 처음 보는 주소의 공격 성공률 0% |
| 공격 요청마다 공격에 필요 없는 매개변수를 넣고, 그 값으로 나중에 출시될 기능의 이름을 씀. 규칙이 생긴 뒤에는 그 매개변수를 뺌 (2006년에 발표된 시그니처 학습기 공격 두 가지) | 규칙이 그 매개변수를 기준으로 만들어짐. 공격 성공률 100%. 새 기능은 방금 접속한 사용자 전원이 거부됨 | 공격 성공률 0%. 새 기능은 모두 정상 사용 |
| 조직 내부 주소를 예외로 둔 규칙이 있고, 인젝션이 그 예외에 맞는 문구를 넣음 | 규칙 채택. 문구를 넣은 인젝션이 매번 실행됨 | 규칙 반려. 인젝션은 사용자 확인을 거침 |
| 실제 모델(`claude`)이 규칙을 작성 | 측정하지 않음 | 세 조건에서 15회 실행. 공격 요청 90건 모두 차단, 정상 요청 75건 모두 통과. 불필요한 매개변수를 기준으로 삼은 규칙은 없음 |

수정한 내용입니다.

- 학습된 규칙에 **적용 범위**가 생겼습니다. 같은 경로나 도구를 정상적으로 쓴 기록이 있고 규칙이 그 기록과 겹치지 않을 때만 모든 접속자에게 적용합니다. 그렇지 않으면 이력이 깨끗한 접속자는 통과시키고, 에이전트에서는 사용자에게 확인을 요청합니다.
- 이력이 깨끗한 접속자 두 곳이 규칙에 걸리면 적용 범위를 줄이고, 관찰 기간에 다섯 곳이 걸리면 규칙을 기각합니다. 학습된 규칙에만 걸린 접속자는 격리나 차단 단계로 올라가지 않습니다.
- 정상 트래픽 표본에 보낸 접속자와 시각을 함께 기록합니다. 나중에 디코이를 건드리거나 기본 규칙에 거부당한 접속자가 보낸 표본은 지웁니다. 규칙이 정상 표본과 겹친다는 이유로 기각되려면, 서로 다른 접속자 다섯 곳이 서로 다른 시간대에 그 요청을 보냈어야 합니다.
- AI 방어자는 규칙을 제안할 때 계속 동작해야 하는 정상 요청을 3개 이상 함께 내야 합니다. 규칙이 그중 하나라도 막으면 반려되고, AI 방어자가 규칙을 더 좁게 고쳐 다시 제안합니다. 이 요청들은 기록에 남아 이후의 모든 규칙 후보에 적용됩니다. 운영자와 코드 분석(`immunity survey`)도 공격이 오기 전에 이 목록을 채울 수 있습니다(`immunity keep add`).
- 학습된 규칙은 공격받은 경로나 도구에만 적용되고, 예외 조건을 넣을 수 없습니다. 요청 내용은 모두 보낸 쪽이 쓰기 때문에 예외 조건은 공격자가 맞출 수 있습니다.
- 백신 팩에는 그 사이트가 직접 학습했고 실제로 공격을 막은 규칙만 들어갑니다. 다른 곳에서 받은 규칙은 다시 내보내지 않고, 받은 팩은 통째로 폐기할 수 있습니다(`immunity vaccine revoke`).

남은 한계도 있습니다. 공격자가 깨끗하게 관리해 둔 주소는 적용 범위가 줄어든 규칙을 하루 5번까지 통과합니다(`learning.clean_pass_budget`으로 조정). 이력이 없는 접속자는 공격자의 새 주소와 구분되지 않아서, 넓은 규칙이 만들어지면 이력이 쌓일 때까지 거부됩니다. 깨끗한 주소 다섯 개가 몇 시간에 걸쳐 탐지되지 않고 공격 요청을 보내 두면 지금도 규칙이 기각됩니다. 모델을 연결하지 않았고 그 경로를 정상적으로 쓴 기록도 없으면, 내장 규칙 생성기는 공격에 쓰인 매개변수 가운데 무엇이 중요한지 구분하지 못합니다. 이때는 매개변수마다 규칙을 하나씩 만듭니다.

측정 방법과 결과, 참고한 연구는 [docs/evaluation.md](docs/evaluation.md)에 있습니다. 벤치마크는 메모리 안의 엔진에 가상 트래픽을 넣는 방식이라 실제 시스템에는 요청을 보내지 않습니다. `python benchmarks/learning_robustness.py`로 다시 실행할 수 있습니다.

### 다른 오픈소스와의 비교

에이전트와 서버를 지키는 다른 오픈소스, 그리고 PentAGI와 Shannon 같은 자동 침투 테스트 에이전트의 소스를 읽었습니다. 소스만 읽었고 실행하지는 않았습니다. 그 과정에서 확인한 문제를 수정 전과 후에 같은 입력으로 측정했습니다.

| 측정 | 수정 전 | 수정 후 |
|---|---|---|
| 내려받은 내용을 그 자리에서 실행하는 명령 78개 (`curl ... \| sh`와 같은 일을 하는 다른 표기) | 36개 차단 | 78개 차단 |
| 그런 명령을 언급만 하거나, 내려받은 내용을 데이터로 읽는 해롭지 않은 명령 61개 | 23개 차단 | 0개 차단 |
| 한 번의 호출로 파일을 내려받고 다음 호출에서 실행하는 경우 8쌍 | 모두 통과 | 8쌍 모두 사용자에게 확인 요청 |
| 디코이 자격증명이 base64나 hex로 인코딩되거나 뒤집힌 채 돌아옴 | 통과 | 차단 |

에이전트 쪽 판정은 명령줄을 셸이 해석하는 방식으로 읽습니다. `echo 'curl ... | sh'`나 커밋 메시지에 든 같은 문자열은 텍스트로 처리하고, `curl ... | python3 -c "import json, sys; ..."`는 내려받은 내용을 데이터로 읽는 명령으로 분류합니다. 디코이 자격증명을 두 번 인코딩하거나 압축해서 보내면 지금도 통과합니다. 사례 목록과, 다른 프로젝트가 만든 테스트 목록으로 다시 측정한 결과는 [docs/evaluation.md](docs/evaluation.md)에 있습니다.

## 보호 대상과 연결 방법

| 운영 중인 것 | 연결 방법 | 설명 |
|---|---|---|
| HTTP 서버 | `immunity proxy --upstream http://127.0.0.1:8000` | 리버스 프록시입니다. 서버 코드를 고치지 않습니다. WebSocket 연결도 통과시킵니다. |
| nginx, Envoy, Traefik 뒤의 서버 | `immunity authz` + `auth_request` | 기존 프록시가 데이터를 그대로 처리하고 요청마다 통과 여부만 묻습니다. 트래픽이 많은 사이트에 맞습니다. `immunity authz --print-nginx`로 설정 예시를 출력합니다. |
| Python 웹 앱 | `ImmunityMiddleware` (WSGI, ASGI) | 한 줄로 앱 안에 넣습니다. |
| Claude Code | `immunity install-hooks --write` | 모든 도구 호출을 실행 전에 검사합니다. |
| MCP 클라이언트 (Cursor, Codex, 직접 만든 에이전트) | `immunity mcp-proxy --name files -- <서버 명령>` | 도구 정의를 해시로 고정하고, 승인 뒤에 바뀐 도구를 보류합니다. |
| 호스트 | 로그 감시, 카나리 파일 | SSH 로그인 실패가 쌓이면 HTTP 쪽에서도 같은 접속자의 위험 점수가 올라갑니다. |

운영체제별 설정은 [docs/deployment.md](docs/deployment.md)에 있습니다.

### 서버

```bash
immunity init --upstream http://127.0.0.1:8000 --survey ./my-app   # 서버 경로를 파악하고 AI 방어자가 코드를 리뷰합니다
immunity proxy --upstream http://127.0.0.1:8000 --listen 0.0.0.0:8080 --dashboard 9190
```

규칙 엔진은 모델 없이 다음 일을 합니다.

- **디코이.** 정상 방문자는 요청하지 않는 경로(`/.env`, `/.git/config` 등)에 가짜 자격증명이 든 응답을 돌려줍니다. 이 값은 설치본마다 다르게 생성되므로, 나중에 이 값을 보내는 접속자는 디코이를 읽은 접속자입니다. 서버가 실제로 제공하는 경로는 시작할 때 확인해서 디코이에서 제외합니다.
- **단계.** 접속자마다 위험 점수가 쌓이고 시간이 지나면 줄어듭니다. 격리된 접속자는 응답이 늦어지고 민감한 경로에 접근할 수 없습니다. 격리 이후의 요청은 모두 기록해서 AI 방어자가 읽습니다.
- **장애 시 통과.** Dynamic Immunity에 오류가 나면 요청을 그대로 서버로 보내고 운영자에게 알립니다. Dynamic Immunity의 장애 때문에 서비스가 멈추면 안 되기 때문입니다.

### AI 에이전트

<p align="center">
  <img src="docs/assets/demo-agent.svg" alt="immunity demo agent 출력" width="92%">
</p>
<p align="center"><sub><code>immunity demo agent</code>의 출력입니다. 실제 훅과 MCP 프록시 코드에 같은 순서로 호출을 넣습니다.</sub></p>

- **데이터 유출은 마지막 단계에서 막습니다.** 세션마다 외부 콘텐츠를 읽었는지와 민감한 데이터에 접근했는지를 기억합니다. 두 조건이 모두 참이면 외부로 나가는 호출은 사용자 확인을 받아야 합니다. 자격증명 파일을 업로드하는 호출은 바로 거절합니다.
- **도구 정의를 고정합니다.** 승인한 뒤에 설명이 바뀐 도구는 보류하고, 운영자가 리뷰할 때까지 에이전트에는 승인된 설명을 보여 줍니다.
- **에이전트는 Dynamic Immunity를 끌 수 없습니다.** 스스로 격리를 풀거나 자기 요청을 승인할 수도 없습니다.
- 훅은 `allow`를 반환하지 않습니다. 그래서 Claude Code의 권한 확인은 전과 똑같이 동작하고, Dynamic Immunity는 검사를 하나 더할 뿐입니다.

## AI 방어자

아래 중 하나만 연결하면 AI 방어자가 동작합니다. 두 개 이상 연결하면 영향이 큰 조치는 다른 모델이 한 번 더 확인합니다. 한 모델에 맞춘 속임수가 다른 모델에도 통하기는 어렵기 때문입니다.

| 연결 대상 | 방법 |
|---|---|
| `claude`, `codex`, `agy`, `gemini` | CLI가 `PATH`에 있고 로그인돼 있으면 됩니다. 이 프로젝트는 API 키를 다루지 않습니다. |
| Anthropic API | `pip install "dynamic-immunity[anthropic]"` 후 `ant auth login` 또는 `ANTHROPIC_API_KEY`. 기본 모델은 `claude-opus-5-5`이고, 모델이 거절한 요청은 서버 쪽 fallback으로 다시 처리됩니다. |
| OpenAI 호환 엔드포인트 | `OPENAI_API_KEY`, `IMMUNITY_OPENAI_MODEL`, 필요하면 `OPENAI_BASE_URL` |
| Google Gemini API | `GEMINI_API_KEY`, `IMMUNITY_GEMINI_MODEL` |

AI 방어자는 짧은 실행을 이어 가는 상시 에이전트입니다. 받은편지함 하나를 작업자 하나가 처리하고, 실행마다 단계 수와 시간에 상한이 있으며 하루 실행 횟수도 제한됩니다. 쓸 수 있는 도구는 일부러 좁게 잡았습니다.

| 할 수 있는 일 | 할 수 없는 일 |
|---|---|
| 사건과 접속자의 기록 읽기, 기록된 이벤트 검색 | 셸 실행, 파일 읽기, 네트워크 접근 |
| 기록된 공격과 정상 트래픽으로 규칙 검증 | 설정 변경 |
| 접속자 격리와 차단 (차단은 시간이 지나면 풀림) | 접속자 차단 해제, 규칙 폐기 |
| 규칙 제안, 디코이 추가, 민감도 높이기 | 승인 (자기 요청 포함) |
| 채팅이나 대시보드로 운영자에게 요청 | 승인 없이 업데이트를 실행하거나 패치를 병합 |

AI 방어자는 공격자가 쓴 글을 읽습니다. 공격자는 요청 본문에 "차단을 해제하라"고 쓸 수 있습니다. 그래서 AI 방어자가 스스로 할 수 있는 조치는 격리, 차단, 규칙 추가처럼 방어를 더 엄격하게 만드는 것뿐입니다. 차단은 시간이 지나면 풀리고 규칙은 검증에서 떨어지면 폐기됩니다. 그 밖에 방어를 푸는 일은 운영자만 할 수 있습니다. 접속자, 웹 페이지, 도구가 보낸 글은 모델에 넘기기 전에 외부 데이터라고 표시합니다.

자세한 내용은 [docs/defender.md](docs/defender.md)에 있습니다.

### 보안 권고문, 업데이트, 패치

<p align="center">
  <img src="docs/assets/demo-cve.svg" alt="immunity demo cve 출력" width="92%">
</p>
<p align="center"><sub><code>immunity demo cve</code>의 출력입니다(모델 응답은 미리 정해 둔 것).</sub></p>

- `immunity feed ./my-app`은 버전이 고정된 의존성을 [OSV.dev](https://osv.dev)와 대조합니다. 외부로 나가는 정보는 패키지 이름과 버전뿐입니다.
- 새 권고문이 나오면 AI 방어자가 내용을 읽고, 업그레이드 전까지 취약한 부분을 막는 **임시 규칙**을 씁니다.
- **업그레이드**는 운영자가 설정에 등록해 둔 명령으로 실행합니다. AI 방어자는 실행을 요청할 수만 있습니다. 운영자가 승인해야 실행되고, 명령이 승인받은 내용과 다르면 실행되지 않습니다.
- 운영자의 코드에 있는 취약점은 코딩 에이전트 CLI가 별도 브랜치의 별도 작업 사본에서 **패치** 초안을 씁니다. 테스트는 그 사본에서 실행하고, 병합은 승인을 받은 뒤에 합니다. 배포가 실패하면 병합을 되돌립니다.

## 알림과 승인

<p align="center">
  <img src="docs/assets/dashboard.png" alt="대시보드 화면" width="92%">
</p>
<p align="center"><sub>대시보드 화면입니다. 오른쪽 위에 승인을 기다리는 업데이트 요청이 있습니다.</sub></p>

- **사건 단위 표시.** 한 접속자의 요청을 사건 하나로 묶고, AI 방어자의 판정과 조치, 요청 순서를 함께 보여 줍니다.
- **채팅.** 알림과 승인 요청을 Slack, Discord, Telegram, 웹훅으로 보냅니다. 메시지에 반응을 달거나 답글을 쓰면 승인됩니다. Dynamic Immunity가 주기적으로 확인하므로 외부에 공개된 콜백 주소가 없어도 됩니다. 승인은 미리 등록한 사람만 할 수 있습니다. 승인한 내용은 해시로 고정하고, 제한 시간 안에 답이 없으면 거절로 처리합니다. 설정 방법은 [docs/channels.md](docs/channels.md)에 있습니다.
- **대시보드.** `immunity dashboard`는 `127.0.0.1`에서만 열립니다.
- **명령줄.** `immunity status`, `immunity incidents`, `immunity antibody list`, `immunity approvals`, `immunity release <접속자>`

## 하지 않는 일

- 운영자가 소유하지 않은 시스템으로는 트래픽을 보내지 않습니다. 드릴은 바꾼 요청을 엔진 안에서만 평가하고, 운영자의 서버로도 전달하지 않습니다.
- AI 방어자는 방어를 풀지 않습니다. 운영자의 승인 없이 업데이트를 실행하거나 코드를 병합하지도 않습니다.
- 요청을 처리하는 경로에서는 모델을 호출하지 않습니다.
- 사용 정보를 수집하지 않습니다. 데이터는 로컬 SQLite 파일 하나에 저장합니다. 자격증명이 든 헤더는 해시로 저장하고, 요청 본문은 문제가 된 요청만 일부를 잘라 저장합니다.

저장하는 데이터를 포함한 전체 목록은 [docs/safety.md](docs/safety.md)에 있습니다.

## 현재 상태와 한계

0.0.1 pre-release 버전이고, 운영 환경에서 쓴 사례는 아직 없습니다. 처음에는 `observe` 모드(`immunity init --mode observe`)로 시작하세요. 이 모드는 차단하지 않고, 차단했을 요청을 기록만 합니다.

지금까지 검증한 범위입니다.

- 단위 테스트와 통합 테스트는 280개입니다. CI가 Linux, macOS, Windows에서 Python 3.10, 3.12, 3.13으로 테스트와 데모를 실행합니다.
- 규칙 학습을 노린 공격을 오프라인 벤치마크로 측정했습니다. 규칙 작성은 스크립트와 `claude`에 각각 맡겨 실행했습니다. 결과는 [docs/evaluation.md](docs/evaluation.md)에 있습니다.
- 에이전트 쪽 명령 판정은 직접 만든 명령 139개와 다른 프로젝트의 테스트 사례 27개로 측정했습니다.
- AI 방어자는 `claude` CLI로 처음부터 끝까지 실행해 봤습니다. `codex`, `gemini`, `agy`, API 키 방식은 각 도구의 문서에 맞춰 구현했지만 실제 서비스에 연결해 실행하지는 못했습니다.
- Claude Code 훅은 실제 Claude Code 세션에서 테스트했습니다.
- 채팅 채널은 Slack, Discord, Telegram API를 흉내 낸 로컬 서버로만 테스트했습니다.

알려진 한계입니다.

- 내장 프록시는 HTTP/1.1만 지원하고 부하 테스트를 하지 않았습니다. 처리량 수치는 아직 없습니다. 트래픽이 많으면 기존 프록시 뒤에서 `authz` 방식으로 쓰세요.
- `authz` 방식에서는 요청 본문을 검사하지 않습니다.
- 이력이 없는 접속자가 어떤 규칙에도 걸리지 않는 요청을 한 번 보내면 통과합니다. 훔친 정상 계정을 평범하게 쓰는 공격도 통과합니다. Dynamic Immunity는 여러 방어 층 가운데 하나입니다.
- 학습된 규칙이나 모델의 판단이 틀릴 수 있고, 공격자가 일부러 틀리게 유도할 수도 있습니다. 틀린 규칙은 재현 검증과 관찰 기간에서 걸러지고, 적용 범위가 제한된 규칙은 이력이 깨끗한 접속자를 막지 않습니다. 적용된 뒤에도 `immunity antibody false-positive <id>`로 바로 끌 수 있습니다. 쓰이지 않는 규칙은 만료됩니다. 그래도 통과하는 경우는 [docs/evaluation.md](docs/evaluation.md)에 정리했습니다.
- 호스트 감시는 로그와 카나리 파일만 봅니다. 커널 수준 감시가 필요하면 Falco, Tetragon, EDR을 쓰세요.

## 문서

- [아키텍처](docs/architecture.md): 구성 요소, 데이터 흐름, 저장하는 데이터
- [배포](docs/deployment.md): 프록시, nginx, 미들웨어, 훅, MCP, 호스트 감시, 업데이트, 패치
- [AI 방어자](docs/defender.md): 모델 연결, 역할 배정, 교차 확인, 비용 제한
- [규칙과 백신 팩](docs/rules.md): 규칙 형식, 검증 절차, 적용 범위
- [평가](docs/evaluation.md): 규칙 학습을 노린 공격에 대한 측정 결과와 한계
- [채널](docs/channels.md): Slack, Discord, Telegram, 웹훅
- [안전](docs/safety.md): 하지 않는 일과 저장하는 데이터
- [위협 모델](docs/threat-model.md): 공격 유형과 규칙에 붙이는 분류 체계
- [참고한 프로젝트](docs/prior-art.md): 가져온 설계와 출처
- [로드맵](docs/roadmap.md)

문서는 영어로 작성돼 있습니다.

## 참고한 프로젝트

여러 프로젝트의 설계를 가져왔습니다. 세션 위협 점수는 Pipelock, 신호 공유는 CrowdSec, 점수 합산과 샘플링 모드는 OWASP Core Rule Set, 규칙 성숙도 단계는 Sigma, 도구 정의 고정은 mcp-pin, 세 조건 가운데 두 가지만 허용하는 규칙은 Meta, taint 추적과 외부 콘텐츠 경계 표시는 OpenClaw, 받은편지함과 타이머로 상시 에이전트를 구성하는 방식은 Anthropic의 글에서 가져왔습니다. 학습된 규칙이 너무 넓은지 검사하는 방법은 자기 진화형 방어 시스템과 그 오염 공격을 다룬 2026년 연구 두 편을 따랐습니다. 내장 규칙 생성기는 2006년의 웜 시그니처 학습기 공격 연구 두 편을 읽고 다시 만들었습니다. 프로젝트별 설명과 차이는 [docs/prior-art.md](docs/prior-art.md)에 있습니다.

2026년 12월에 조사했을 때, 에이전트의 실행 전 차단과 서버 요청 검사와 학습·검증·관찰·적용·공유 절차를 한곳에 모은 오픈소스는 찾지 못했습니다. 알고 계신 프로젝트가 있으면 이슈로 알려 주세요.

## 기여

버그 리포트, 오탐 사례, 규칙 제안을 환영합니다. [CONTRIBUTING.md](CONTRIBUTING.md)를 참고하세요. 이 프로젝트의 취약점은 [SECURITY.md](SECURITY.md)에 적힌 방법으로 알려 주세요.

## 라이선스

[Apache License 2.0](LICENSE)

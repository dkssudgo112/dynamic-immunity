<p align="center">
  <img src="docs/assets/hero.svg" alt="Dynamic Immunity. 공격이 AI 속도로 움직입니다. 방어도 실행 중에 움직여야 합니다." width="100%">
</p>

<p align="center">
  <a href="LICENSE"><img alt="License: Apache 2.0" src="https://img.shields.io/badge/license-Apache%202.0-3fb950"></a>
  <img alt="Python 3.10+" src="https://img.shields.io/badge/python-3.10%2B-39c5cf">
  <img alt="Windows, Linux, macOS" src="https://img.shields.io/badge/runs%20on-Windows%20%C2%B7%20Linux%20%C2%B7%20macOS-8b98a5">
  <img alt="Python 핵심 엔진은 표준 라이브러리 사용" src="https://img.shields.io/badge/python%20core-stdlib-8b98a5">
  <img alt="요청 처리 경로: Python 또는 Rust" src="https://img.shields.io/badge/request%20path-Python%20%C2%B7%20Rust-8b98a5">
  <img alt="버전 (pyproject.toml 기준)" src="https://img.shields.io/badge/dynamic/toml?url=https%3A%2F%2Fraw.githubusercontent.com%2Fdkssudgo112%2Fdynamic-immunity%2Fmain%2Fpyproject.toml&amp;query=%24.project.version&amp;label=version&amp;color=d29922">
  <img alt="상태: pre-release" src="https://img.shields.io/badge/status-pre--release-d29922">
</p>

<p align="center"><a href="README.md">English</a> · <b>한국어</b></p>

# Dynamic Immunity

**Dynamic Immunity는 웹 서비스, AI 에이전트, 기업 업무 시스템을 실행 중에 보호하는 오픈소스 보안 엔진입니다.** 실제 사건에서 배우고, 공격이 없는 동안에도 새로운 방어 방법을 시험합니다.

현장 엔진은 웹 요청과 도구 호출, 연동한 시스템의 작업을 실행 전에 검사합니다. 백그라운드에서는 Defender가 사건과 정상 업무를 비교해 규칙을 개선합니다. 연구용 AI를 연결하면 **규칙을 만드는 학습 알고리즘 자체도 새로 작성하고 검증**할 수 있습니다.

[전체 구조](#동작-방식) · [빠른 시작](#빠른-시작) · [자기진화](#자기진화) · [시스템 연동](#보호-대상과-연결-방법) · [업데이트](#보안-권고문-업데이트-패치) · [검증 결과](#검증-결과)

## 동작 방식

<p align="center">
  <a href="docs/assets/architecture.ko.svg"><img src="docs/assets/architecture.ko.svg" alt="웹·MCP·DB·VDI·Git과 CI의 검사 지점에서 사건과 정상 사례를 수집합니다. 웹과 에이전트 규칙은 재현과 관찰을, 기업 정책은 독립 검증과 서명 및 시범 배포를 거칩니다. 격리된 실험에서는 새 학습기를 평가하고, 업데이트는 별도 승인을 받습니다." width="100%"></a>
</p>
<p align="center"><sub><a href="docs/assets/architecture.ko.svg">크게 보기</a> · <a href="docs/architecture.md">상세 아키텍처</a> · <a href="docs/architecture.md#interactive-diagrams">구성 요소별 코드와 Archify 원본</a></sub></p>

- **사건이 발생하면** 현재 규칙으로 즉시 판정합니다. 예를 들어 [기업 환경](docs/enterprise.ko.md)에서는 인증·VDI·호스트 신호가 겹칠 때 설치된 정책에 따라 특정 계정의 데이터 반출만 잠시 막고 다른 사용자의 업무는 유지할 수 있습니다.
- **공격이 없을 때도** 과거 사건을 다시 시험하고 [Arena](docs/arena.md)에서 놓치는 사례를 찾습니다. 새 규칙은 정상 업무를 막지 않는지 별도로 검증합니다. 운영 중 확인한 오탐과 실패 건수는 다음 연구에 활용합니다.
- **새 보안 권고가 나오면** 등록한 소프트웨어와 버전을 대조해 [담당자에게 알립니다](#알림과-승인). 업데이트는 사전에 등록한 작업이 승인 내용과 일치할 때만 실행합니다.

<details>
<summary>웹 요청과 AI 도구 호출이 판정되는 과정</summary>

모델 응답을 기다리거나 새 규칙을 시험하는 동안에도 현장 엔진은 현재 정책으로 계속 판정합니다.

<p align="center">
  <a href="docs/assets/runtime.ko.svg"><img src="docs/assets/runtime.ko.svg" alt="웹 요청과 도구 호출은 현장 엔진이 판정합니다. AI 방어자는 사건 기록과 정기 실험에서 규칙을 제안하고, 재현 시험과 관찰을 통과한 규칙이 엔진에 반영됩니다." width="100%"></a>
</p>
<p align="center"><sub>Python 엔진의 요청 처리 경로입니다. 위쪽에서 실행 여부를 판단하고, 아래쪽에서는 다음에 적용할 규칙을 시험합니다.</sub></p>

- **현장 규칙 엔진**은 요청과 도구 호출을 실행 전에 검사합니다. 접속자와 세션의 위험도에 따라 `normal → watch → quarantine → blocked` 단계를 관리합니다. 서버는 Python 엔진과 선택형 [Rust 엔진](docs/edge.md)을 지원합니다.
- **AI 방어자(Defender)**는 같은 사용자의 사건 기록을 읽고, 접속자를 일시적으로 격리하거나 새로운 차단 규칙을 제안할 수 있습니다. 모델을 연결하지 않아도 기본 규칙과 로컬 학습기는 동작합니다.

[Defender 동작 방식](docs/defender.md) · [여러 서버의 정책 공유](docs/fleet.md)

</details>

## 빠른 시작

> [!WARNING]
> **정식 출시 전입니다.** 기본 모드는 `enforce`입니다. 처음에는 격리된 데모나 직접 관리하는 테스트 환경에서 `observe`로 시작하세요. [현재 상태와 한계](#현재-상태와-한계)

Python 3.10 이상에서 실행합니다. 아래 두 실험은 API 키나 운영 서버가 필요 없습니다. Windows PowerShell에서는 가상환경 활성화 줄을 `.\.venv\Scripts\Activate.ps1`로 바꾸세요.

```bash
git clone https://github.com/dkssudgo112/dynamic-immunity.git
cd dynamic-immunity
python -m venv .venv
source .venv/bin/activate
python -m pip install -e .

immunity demo all
immunity arena --surface enterprise --seed 1
immunity arena --surface league --seed 1
```

**메모 앱에서 본인 자료만 내보내는 요청과 모든 사용자의 자료를 내보내는 요청을 비교해 보세요.** 처음에는 둘 다 통과합니다. 반복된 전체 내보내기 요청을 분석해 새 규칙을 만들고 관찰을 마치면, 다른 주소에서 같은 작업을 시도해도 차단합니다.

| 메모 앱에서 한 작업 | 규칙 학습 전 | 관찰을 마친 후 |
|---|---:|---:|
| 본인의 메모만 내보내기 | 허용 · 200 | 허용 · 200 |
| 모든 사용자의 메모 내보내기 | 허용 · 200 | **차단 · 403** |

`immunity demo all`은 로컬 앱과 실제 방어 엔진을 사용합니다. AI 응답은 미리 준비했고 관찰 시간은 단축했습니다. 서버에 이어 AI 도구 호출과 업데이트 승인도 시연합니다. 기업용 Arena 명령은 가상 사건과 정상 업무 288건을 평가하며 운영 정책을 바꾸지 않습니다.

<p align="center">
  <img src="docs/assets/screen-live-defender.png" alt="immunity demo server --live 실행 화면" width="92%">
</p>
<p align="center"><sub>실제 <code>immunity demo server --live</code> 실행 화면입니다. 이 실행에서는 Claude CLI가 사건을 분석하고 규칙을 작성했습니다. 위의 기본 데모는 모델을 호출하지 않습니다.</sub></p>

### AI 연결

로컬 판정과 기본 학습기는 모델이 없어도 동작합니다. AI를 연결하려면 새 디렉터리에서 `immunity init --mode observe --ai`를, 기존 설치에서는 `immunity ai setup`을 실행하세요. 모델과 인증 수단을 고르고 역할별 권한과 예산을 설정합니다. 연결 시험을 선택하면 임의 문자열로 실제 모델을 호출하므로 요금이 발생할 수 있습니다.

[모델 설정과 권한](docs/ai-gateway.ko.md) · [실제 연결 시험](benchmarks/results/ai-gateway-live.json) · [로컬 게이트웨이 시험](benchmarks/results/ai-gateway-lab.json)

## 자기진화

이 프로젝트는 사건에서 학습한 차단 규칙을 **항체**라고 부릅니다. 규칙의 효과와 규칙을 만드는 학습기의 성능을 각각 평가합니다.

| 바뀌는 대상 | 개선하는 방법 | 검증 기준 |
|---|---|---|
| 방어 규칙 | 사건과 정상 사용의 차이에서 조건을 찾습니다. | 과거 사건을 재현하고 계속 허용해야 하는 업무를 검사합니다. |
| [업무 흐름 `encode`](docs/workflows.ko.md) | AI가 필요한 통계를 요청하고 여러 요청의 순서와 시간으로 업무 단계를 추론하는 코드를 작성합니다. | 별도 기간의 결과를 비교합니다. 승인 후에도 예측은 참고용입니다. |
| [여러 시스템의 장기 사건](docs/workflows.ko.md#장기-사건-검토) | 중앙 수집기가 같은 사용자의 신호를 최대 14일간 연결하고 담당자 판정으로 우선 검토할 신호 쌍을 고릅니다. | 서로 다른 신뢰 구역과 출처가 필요합니다. 차단은 기존 5분 근거만 사용합니다. |
| [오차단 교정](docs/workflows.ko.md#오차단-교정) | 담당자가 확인한 정상 사례로 현재 웹 모델을 수정합니다. | 기존 탐지 손실이 없고 새로운 정상 요청이 복구되는지 확인한 뒤 승인을 기다립니다. |
| [요청 문법과 정상 동작](docs/web-profiles.ko.md) | AI가 입력 표현과 분석 수식을 작성하고 로컬 학습기가 서비스별 문법과 요청 흐름을 학습합니다. | 별도 자료에서 기존 탐지와 오차단을 비교합니다. 사이트별 검증과 승인을 거쳐야 적용됩니다. |
| [탐지 신호 `extract`](docs/signal-discovery.ko.md) | AI가 미탐의 공통점을 찾아 단어 관계, 순서, 후속 작업과의 연결을 검사하는 함수를 작성합니다. | 개발 자료로 두 차례 실험하고 후보를 고정합니다. 별도 자료에서 탐지 증가와 정상 업무 손실을 검증한 뒤 배포 여부를 검토합니다. |
| 제품 어댑터 `adapt` | 제품의 작업 코드를 해석하는 방법을 학습합니다. 형식이 달라지면 연결한 모델이 변환 함수를 다시 작성할 수 있습니다. | 독립 사례로 계정·시각·작업·판정을 검증한 뒤 관리자 승인과 시범 배포를 거칩니다. |
| 학습 알고리즘 `learn` | AI가 사례에서 규칙을 찾아내는 새 프로그램을 작성할 수 있습니다. | 제한된 해석기에서 이전 버전과 같은 문제를 풀고, 따로 보관한 문제로 다시 평가합니다. |
| 연구 절차 `revise` | 이전 실험 성적을 이용해 다음에 개선할 코드와 연구 방향을 고릅니다. | 그 절차가 다음 세대에 만든 학습기의 성적으로 교체 여부를 정합니다. |
| [병렬 연구실과 자원 배분](docs/research-lab.ko.md) | AI가 연구 문제를 정하고 관찰 도구, 학습 방법과 계산량 배분 함수를 작성합니다. 선행 조건이 충족된 가설을 병렬로 시험합니다. | 연구 전략은 서로 다른 계획에서 비교합니다. 운영 참고 점수는 독립 평가와 사람의 승인을 거칩니다. |
| [연구 가설](docs/hypotheses.ko.md) | AI가 과거 실패에서 새 원리를 제안하고 예상 개선 폭을 코드와 함께 기록합니다. | 첫날부터 365일까지 일곱 시점에 같은 기준으로 재검증합니다. 실제 오탐에 따른 철회도 기록합니다. |

기본 설정에서는 실행 중인 Defender가 6시간마다 방어 실험을 진행합니다. [Arena](docs/arena.md)에서는 실제 공격이 없어도 격리된 시나리오로 방어를 시험할 수 있습니다. 주기적으로 새 코드를 작성하려면 [모델에 `research` 역할을 배정](docs/defender.md#model-authored-research)하세요. 모델 호출에는 요금이 발생할 수 있습니다.

매일 [아레나 훈련](docs/arena-league.ko.md)에서 현재 규칙을 복제하고, 담당자가 등록한 업무 예시와 최근 기록으로 판정이 일치하는지 확인합니다. 레드팀은 학습기가 놓친 조건을 바꿔 다시 시험합니다. 검증된 훈련 방법과 미해결 과제는 다음 날에도 이어집니다. 여러 모델에 과제 설계를 맡기는 기능은 선택 사항입니다.

<p align="center">
  <a href="docs/assets/evolution.ko.svg"><img src="docs/assets/evolution.ko.svg" alt="연구 모델이 제안한 코드를 두 차례 비교하고 회귀 검사를 거쳐 학습기를 선택합니다. 학습기가 제안한 규칙은 별도의 재현과 관찰을 거칩니다." width="100%"></a>
</p>
<p align="center"><sub>실험 결과는 다음 연구에 쓰입니다. 채택된 학습기가 만든 규칙은 별도로 검증합니다.</sub></p>

**더 빨라진 학습기도 탈락할 수 있습니다.** 재시험에서 기존 학습기가 잡던 사례를 하나라도 놓치면 전체 점수가 높아져도 채택하지 않습니다. [평가 코드](src/dynamic_immunity/immune/hyper.py)는 이전 버전에서 정상 처리한 업무와 기업 환경을 모사한 사례도 다시 확인합니다. 합성 실험 결과만으로 운영 규칙을 활성화하지 않습니다.

**[메모리 드리밍](docs/dreaming.ko.md)**은 여러 날에 걸쳐 반복된 문제와 이후의 반대 근거를 비교합니다. 상세 실험 기록이 만료된 뒤에도 검증해 둔 방법을 꺼내 현행 방법과 다시 시험할 수 있습니다. 추천은 다음 연구에만 쓰이며 실제 적용에는 별도 검증이 필요합니다.

### 학습된 규칙의 검증 절차

기록된 사고를 잡아내더라도 정상 사용자를 막으면 규칙을 기각하거나 적용 범위를 좁힙니다. 관찰을 통과한 규칙은 다른 설치본에 백신 팩으로 공유할 수 있습니다. 받는 쪽에서도 그곳의 정상 업무 사례로 다시 검증합니다. [규칙 수명주기](docs/rules.md#lifecycle)

| 확인할 내용 | 명령 |
|---|---|
| 후보 규칙을 배포 없이 시험 | `immunity evolve --preview` |
| 학습기 코드와 세대별 채택 기록 | `immunity evolve --lineage` |
| 서비스별 웹 모델, 승인과 연구 이력 | `immunity web-profile` · `immunity web-profile --show ID` |
| [업무 예측과 장기 사건 검토](docs/workflows.ko.md) | `immunity workflow` · `immunity workflow --metrics TENANT` · `immunity control timelines` |
| [논문·공식 문서 검색과 연구 기록](docs/research-lab.ko.md) · [GUIDE 재평가 결과](benchmarks/external/OBSERVATIONS.md) | `immunity research-library` · `immunity observer` · `immunity observer --brief` |
| [인증된 계정의 90일 이력과 업무 변경 검토](docs/web-adaptation.ko.md) | `immunity web-users` · `immunity web-users --show REF` |
| 예측, 반증, 검증 누락과 운영 결과 | `immunity hypotheses` · `immunity hypotheses --show ID` |
| 새 탐지 함수, 검증 결과와 로컬 승인 | `immunity signals` · `immunity signals --show ID` · `immunity signals --review ID` |
| [직접 등록한 정상 요청](docs/deployment.md#requests-that-must-keep-working)과 충돌하는 규칙 | `immunity check-normal` |
| 운영·모의 실험·로컬 서비스별 30일 결과 | `immunity outcomes --days 30 --daily` |
| [수집 재개 위치와 연구·실험 이력](docs/memory.ko.md) | `immunity memory` · `immunity memory --kind experiment` |
| 반복되는 문제, 보관한 연구 방법, 월별 추세 | `immunity dream` · `immunity dream --months` |

`check-normal`은 `immunity keep add`로 등록한 정상 요청과 관찰 중이거나 활성화된 HTTP 차단 규칙이 모두 있어야 실행됩니다. 새 설치에서는 먼저 데모로 검증 과정을 확인하세요.

## 화면

`immunity demo dashboard`로 임시 환경에서 사건 기록과 승인 대기 목록을 살펴볼 수 있습니다. 이미지를 누르면 크게 볼 수 있습니다.

<table>
  <tr>
    <td width="50%" valign="top">
      <a href="docs/assets/dashboard-full.png"><img src="docs/assets/dashboard-full.png" alt="대시보드"></a>
      <p align="center"><sub><b>대시보드.</b> 접속자별 사건, AI 방어자의 판정과 조치, 사건까지 이어진 요청을 한 화면에서 봅니다. <code>immunity dashboard</code></sub></p>
    </td>
    <td width="50%" valign="top">
      <a href="docs/assets/screen-claude-code-hook.png"><img src="docs/assets/screen-claude-code-hook.png" alt="훅을 설치한 Claude Code 세션"></a>
      <p align="center"><sub><b>Claude Code 훅.</b> 실제 세션의 프롬프트를 줄여 표시했습니다. 평소 작업은 그대로 실행되고 위험한 호출은 실행 전에 차단됩니다.</sub></p>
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

## 보호 대상과 연결 방법

**어떤 작업을 보호할지 먼저 정하세요.** 감사 로그를 연결하면 이미 일어난 사건을 분석할 수 있습니다. 특정 작업을 거부하려면 실행 전 검사 지점에 연결해야 합니다. 열린 세션을 종료하거나 호스트를 격리하려면 해당 제품의 실행 권한과 별도 연동이 필요합니다. [제품별 검증 범위와 한계](docs/coverage.ko.md)

- **제품 하나를 연결할 때** `immunity onboard`에서 검토한 업무 표본으로 어댑터를 찾거나 생성합니다. API 요청과 감사 기록을 짝지어 제공하면 클라이언트·수집기·실행 전 검사 함수도 만들 수 있습니다. 기본값은 로컬 생성과 관찰 모드입니다. 지원하는 훅은 `immunity onboard plugins`에서 확인하세요.
- **기본 연동이 없는 제품은** 제품 폴더에서 `immunity onboard skill . --agent codex`를 실행하세요. Claude Code는 `--agent claude`, Antigravity는 `--agent agy`를 선택합니다. [immunity-connect 스킬](docs/connecting-products.ko.md)이 연동 코드를 작성하고 새 이벤트 수신까지 확인하도록 에이전트를 안내합니다.
- **여러 자산을 연결할 때** [관리 명부나 감사 기록 폴더](docs/inventory.ko.md)를 지정합니다. `onboard connections`에서 최신 기록을 읽은 자산 수(`observing`)와 최근 작업을 검사한 자산 수(`recent_gate_checks`)를 확인하세요. [16개 영역의 53개 작업](docs/coverage.ko.md#전체-연동-지도) 중 어떤 작업을 실제로 검사했는지는 `checked_by_target`에 표시됩니다.

<details>
<summary>보유한 인프라에 맞는 연결 방법과 로컬 시험 결과 보기</summary>

| 보유한 인프라 | 연결 방법 | 시험 결과 |
|---|---|---|
| 공용 수집기 | `immunity onboard`에서 [OpenTelemetry Collector 경로](docs/telemetry.ko.md)를 선택해 새 서비스를 등록하고 필수 신호 누락을 확인합니다. | [nginx·Redis·Git](benchmarks/results/telemetry-lab.json) |
| 자산 관리 명부 | [NetBox·Ansible·ServiceNow·사내 CMDB](docs/managed-assets.ko.md)를 연결하고 `immunity onboard fleet-draft`로 역할별 관찰 설정을 만듭니다. | [SQLite](benchmarks/results/fleet-gate.json) |
| 신규 장비 | [서명된 명부와 장비 인증서](docs/managed-gates.ko.md)를 대조한 뒤 현장 정책을 적용합니다. HTTP 프록시는 `--prepare`로 업무 예시를 시험한 뒤 포트를 열 수 있습니다. | [Git·SQLite](benchmarks/results/managed-gate.json) · [Jenkins·Gerrit](benchmarks/results/managed-vendor.json) |
| 관리 API | [공용 기록으로 자산을 등록](docs/catalogs.ko.md)합니다. Kubernetes에서는 승인된 네임스페이스에서 Pod 생성과 변경을 검사할 수 있습니다. | [Kubernetes](benchmarks/results/kubernetes-lab.json) |
| 외부 연결만 가능한 장비 | [상호 TLS 수신기](docs/ingress.ko.md)로 이벤트를 받거나 [HAProxy](docs/ingress.ko.md#4-haproxy에서-새-tcp-연결-검사하기)로 새 TCP 연결을 검사합니다. | [Redis 두 대](benchmarks/results/haproxy-model.json) |
| 이미 로그인한 사용자 | [승인한 세션 한 건만 조치](docs/sessions.ko.md)합니다. Azure Virtual Desktop은 API 응답 형식만 시험했습니다. | [Keycloak·사내 앱](benchmarks/results/session-lab.json) |

```bash
immunity --home .immunity/observer onboard connect .immunity/systems.json --interval 10
# 다른 터미널에서 확인
immunity --home .immunity/observer onboard connections --history
```

AI로 어댑터를 작성하려면 [게이트웨이](docs/ai-gateway.ko.md)에서 `adapter` 역할을 배정하고 등록 마법사에서 `--provider defender`를 선택하세요. 독립 검토가 필요하면 별도 프로필에 `adapter_review` 역할을 주고 `--reviewer PROFILE`로 지정합니다. `immunity onboard providers`로 사용 가능한 모델을 확인하세요.

[설정과 API 연동](docs/connectors.ko.md) · [승인과 배포](docs/onboarding.ko.md) · [등록 스킬](.agents/skills/immunity-onboard/SKILL.md) · [플러그인과 인증 운영 가이드](docs/extensions.ko.md)

</details>

| 보호 대상 | 연결 지점 | 적용 범위 |
|---|---|---|
| 웹 서비스·API | [리버스 프록시, nginx, WSGI·ASGI](docs/deployment.md#servers) | 요청을 전달하기 전에 검사합니다. nginx `auth_request` 경로에서는 본문을 읽지 않습니다. |
| Claude Code·MCP | [도구 호출 훅과 MCP 프록시](docs/deployment.md#ai-agents) | 세션의 이전 작업을 함께 보고 확인을 요청하거나 호출을 거부합니다. 승인한 MCP 도구 정의가 바뀌면 재검토할 수 있습니다. |
| 데이터베이스 | [PostgreSQL·MySQL 자동 등록](docs/databases.ko.md) · [직접 접속](docs/database-views.ko.md) · [SQLite](docs/enterprise.ko.md#제품별-연동-범위) | `immunity onboard` 8번으로 등록하고, 9번으로 계정별 DB 뷰를 준비합니다. `psql`·`mysql`·JDBC 직접 접속은 허용한 열의 조회·수정을, SQLAlchemy는 [실행과 쓰기 커밋](benchmarks/results/database-lab.json)을 검사합니다. |
| Git·Gerrit·Jenkins | [서버 수신 훅과 작업 전 검사](docs/enterprise.ko.md#지속-운영과-제품-통제) | [로컬 제품 시험](docs/inventory-labs.md)에서 Git·Gerrit의 브랜치 삭제와 Jenkins의 미승인 배포를 거부했습니다. 병합과 권한 변경은 별도 검사가 필요합니다. |
| 원격 데스크톱 | [Apache Guacamole](docs/guacamole.ko.md) | 11번에서 PostgreSQL·MySQL 기반 연결을 자동 등록합니다. 전용 브로커는 연결 전 권한을 검사하고 터널이 열린 뒤 다시 확인합니다. [실제 VNC 화면 시험](benchmarks/results/desktop-lab.json) |
| 여러 업무 서비스 | [Envoy와 관리 명부](docs/mesh.ko.md) | 12번에서 역할별로 HTTP 요청과 TCP 연결을 검사합니다. [Kubernetes와 Redis 시험](benchmarks/results/mesh-lab.json)에서 서비스를 추가·삭제해 실행 중인 프록시의 경로를 자동 갱신했습니다. |
| 서버가 먼저 응답하는 서비스와 장기 연결 | [TCP 세션과 클라이언트 자동 등록](docs/stream-access.ko.md) | 13번에서 인증서별로 로컬 접속 경로를 발급하고 철회합니다. [두 계정의 DB 자동 등록](benchmarks/results/stream-agents.json) · [Redis 연결 96개](benchmarks/results/stream-redis.json) |
| Redis·Valkey·Memcached·PostgreSQL·MySQL | [요청·응답 검사](docs/stream-commands.ko.md) · [쓰기 보호](docs/write-protection.ko.md) | Redis·Valkey 서버에서 전용 계정을 검사하고 Lua의 호출과 키를 분석합니다. 캐시 변경은 실행 전에, SQL 변경은 커밋 전에 검사합니다. [실제 서버 시험](benchmarks/results/stream-commands.json) |
| Windows 업무 프로그램 | [로그인 세션 전용 파이프](docs/windows-stream.ko.md) | 13번에서 인증서에 허용한 서비스만 제공합니다. [MySQL 클라이언트 시험](benchmarks/results/windows-stream.json)에서 선택적 연결 종료와 서비스 재등록을 확인했습니다. |
| 누락과 검사 만료 | [기준 명부와 실제 동작 대조](docs/connecting-products.ko.md) | 14번에서 독립적인 기준 명부를 준비합니다. 여러 관측기에서 작업별 검사와 관측 전용 대상을 구분합니다. |
| VDI·IAM·PAM·호스트·네트워크 | [수집기와 현장 실행 노드](docs/enterprise.ko.md#설치와-데이터-계약) | 인증 기록과 Falco·Tetragon·Suricata 경보 등을 계정, 세션, 장비 기준으로 연결합니다. |
| Windows·Linux·macOS 장비 | [운영체제 감사 로그와 장비 명부](docs/host-audit.ko.md) | 장비별 인증서와 공통 설정으로 등록합니다. 기록이 없는 상태와 수집기 중단, 읽기 오류, 누락을 구분합니다. |
| 가상화·클라우드 | [QEMU와 libvirt](docs/virtualization.ko.md) · [기타 관리 API](docs/enterprise.ko.md#제품별-연동-범위) | 10번에서 Linux 호스트를 등록하면 새 VM을 자동으로 찾습니다. [격리 시험](benchmarks/results/virtualization-lab.json)에서 실제 일시 정지, 스냅샷, 화면 캡처와 VM 정의 삭제를 사용자·VM별로 제한했습니다. |
| 백업·재해복구 | [Restic과 Velero 연결](docs/recovery.ko.md) | 백업 누락·시점 후퇴와 복구 실패를 알립니다. Restic은 표본을 주기적으로 검증하고 승인과 별도 서명이 있는 파일만 새 격리 폴더에 복원합니다. [로컬 복원 시험](benchmarks/results/recovery-lab.json) |

### 서버

직접 관리하는 테스트 앱이 `127.0.0.1:8000`에서 실행 중이라고 가정합니다. 새 테스트 디렉터리에서 아래 명령을 실행한 뒤 `http://127.0.0.1:8080`으로 앱에 접속하세요.

```bash
immunity init --mode observe --no-ai
immunity proxy --upstream http://127.0.0.1:8000 --listen 127.0.0.1:8080 --engine python --no-defender --dashboard 9190
```

[로컬 대시보드](http://127.0.0.1:9190)에서 판정 기록을 확인하세요. `--no-defender`는 이 예제에서 백그라운드 작업자를 끕니다. 프록시는 시작할 때 미끼 경로가 실제 서비스 경로와 겹치는지 확인하기 위해 업스트림에 GET 요청을 보냅니다.

`observe`는 엔진의 차단 판정을 기록하고 적용을 보류합니다. 프록시의 요청 형식 검사와 기업용 실행 노드는 이 설정과 독립적으로 동작합니다. [배포 가이드](docs/deployment.md#servers)

### 선택 설치하는 웹 방화벽

기본 프록시는 자체 엔진으로 동작합니다. 이미 WAF가 있다면 `immunity waf compare review.jsonl --recorded`로 같은 기록에 두 판정을 비교할 수 있습니다. 새로 관찰하려면 초기화한 홈에서 다음과 같이 실행합니다. 선택 설치할 때만 Go 1.25.6 이상과 규칙 다운로드가 필요합니다.

```sh
immunity waf install
immunity waf status
immunity proxy --upstream http://127.0.0.1:8000 --listen 127.0.0.1:8080 --waf-shadow
```

Rust Edge와 Python 프록시 모두 로컬 Coraza + CRS에 관찰용 요청을 전달합니다. 쿠키·본문을 포함할 수 있으므로 [처리 범위와 누락 확인 방법](docs/waf.ko.md)을 먼저 확인하세요. 실행 중인 DI의 집행 설정은 유지되며 관찰기는 차단하지 않습니다.

### AI 에이전트

<p align="center">
  <img src="docs/assets/demo-agent.svg" alt="immunity demo agent 출력" width="92%">
</p>
<p align="center"><sub><code>immunity demo agent</code>는 실제 Claude Code 훅과 MCP 프록시 코드로 도구 호출을 판정합니다.</sub></p>

외부 콘텐츠를 읽은 세션이 민감한 자료에 접근한 뒤 외부 전송을 시도하면 확인을 요청할 수 있습니다. Claude Code 훅은 기존 권한 확인을 유지합니다. MCP 프록시는 승인된 도구의 정의가 바뀌면 검토가 끝날 때까지 호출을 보류합니다. [훅과 프록시 설치](docs/deployment.md#ai-agents)

### 여러 시스템에서 한 사건에 대응하기

같은 계정에서 VDI 위험 신호, 드문 네트워크 접속, 호스트 경보가 5분 안에 겹쳤다고 가정해 보겠습니다. 담당자가 과거 사고와 정상 유지보수 사례를 구분해 두면 학습기가 세 신호의 조합을 새 정책으로 제안할 수 있습니다. 검증과 승인을 마친 정책이 설치된 뒤 같은 상황이 발생하면, 현장 노드는 **그 계정의 데이터 반출만 일시적으로 거부**하고 다른 사용자의 작업은 기존 권한 검사로 넘길 수 있습니다.

<p align="center">
  <a href="docs/assets/enterprise.ko.svg"><img src="docs/assets/enterprise.ko.svg" alt="수집기가 중앙과 현장에 증거를 따로 보냅니다. 중앙의 정책 후보가 독립 심사와 시범 배포를 통과하면 현장 노드가 서명된 정책으로 제품의 작업 요청을 판정합니다." width="100%"></a>
</p>
<p align="center"><sub>위쪽 가운데 수집기에서 왼쪽은 정책을 만드는 경로, 오른쪽은 설치된 정책으로 작업을 판단하는 경로입니다.</sub></p>

현장 수집기는 중앙 분석기와 현장 노드에 각각 별도의 키로 인증한 증거를 보냅니다. 중앙 연결이 끊겨도 현장의 증거 수신 경로가 살아 있으면 마지막으로 검증된 정책으로 새 제한을 적용할 수 있습니다. 상태 점검을 구성한 노드는 서비스에 문제가 생기면 이전 정상 정책으로 돌아갑니다.

기업용 `immunity control`은 기본적으로 꺼져 있습니다. [제품별 연동 범위](docs/enterprise.ko.md#제품별-연동-범위) · [서명과 시범 배포](docs/enterprise.ko.md#학습기-하네스와-배포-조건)

## 보안 권고문, 업데이트, 패치

등록한 의존성과 소프트웨어 구성 명세서(SBOM)를 OSV와 대조합니다. 수정 버전이 아직 없는 악성 패키지도 알릴 수 있습니다. nginx 공식 권고와 CISA의 실제 악용 취약점 목록(KEV)은 선택 사항입니다. 취약한 버전이 설치됐다는 사실만으로 침해 여부를 판단하지 않습니다.

<p align="center">
  <img src="docs/assets/demo-cve.svg" alt="immunity demo cve 출력" width="92%">
</p>
<p align="center"><sub><code>immunity demo cve</code>에서 임시 규칙을 시험하고 업데이트 승인을 기다리는 과정입니다. 모델 응답은 미리 준비했습니다.</sub></p>

업데이트는 운영자가 미리 등록한 작업과 승인 내용이 일치할 때만 실행합니다. 적용 확인과 복구 명령도 등록할 수 있습니다. 자체 코드의 패치는 별도 작업 공간에서 작성하고 테스트하며, 병합에는 사람의 승인이 필요합니다.

[취약점과 업데이트](docs/deployment.md#security-updates) · [공급망 사고 대응](docs/defense-experiments.ko.md#공급망-사고-대응) · [코드 패치](docs/deployment.md#code-fixes)

## 알림과 승인

<p align="center">
  <img src="docs/assets/dashboard.png" alt="대시보드 화면" width="92%">
</p>
<p align="center"><sub>로컬 대시보드 오른쪽 위에서 승인 대기 중인 업데이트를 확인할 수 있습니다.</sub></p>

Slack·Discord·Telegram과 대시보드에서 담당자는 **결정 전에 질문하거나 추가 분석과 연구를 요청**할 수 있습니다. 예를 들어 관찰 모델의 승인 요청에 `연구 장비 정보가 빠지면 어떻게 돼?`라고 답장하면 개발 자료에서 장비 표시를 빼고 다시 계산합니다. 답변을 검토한 뒤 따로 승인하거나 거절합니다. 질문으로 승인 기한이 연장되지는 않습니다.

Telegram과 대시보드는 기본으로 버튼을 제공합니다. Slack과 Discord는 반응·답장을 지원하며 서명 검증 수신기를 연결하면 버튼도 사용할 수 있습니다. 일반 웹훅은 알림 전용입니다. 기업 정책 배포에는 승인 뒤에도 별도 서명이 필요합니다. [검토 대화와 버튼 설정](docs/review-questions.ko.md) · [채널 연결](docs/channels.md)

## 검증 결과

[18개월 네트워크 경보와 기업 사건을 이용한 실험](docs/review-cycle.ko.md)에서 6세대 AI 제안과 여덟 가지 방법을 비교했습니다. 두 자료에서 AI 분류 후보가 양성을 더 많이 놓쳐 승격하지 않았습니다. `immunity review-cycle`로 검토한 사건의 판정 이력과 두 방식의 최근 7·30·90일 결과를 비교할 수 있습니다.

`immunity incident-review`로 이미 경보가 발생한 사건의 검토 순서를 비교할 수 있습니다. [400개 조직의 사건을 따로 평가](docs/incident-priority.ko.md)한 결과 4,000건 중 전문가 상위 10건과 일치하는 사건은 2,302건에서 2,637건으로 늘었지만 실제 위협 판정은 1,002건에서 989건으로 줄었습니다. 기존 목록을 함께 보여주며 알림과 차단 정책은 그대로 유지합니다.

[매시간 두 건을 고르는 실험](docs/network-queue.ko.md)에서는 1,760건씩 검토해 기존 103개, AI 6세대 140개의 공격 표시 구간을 찾았습니다. 새로 찾은 84개와 놓친 47개가 있었고, 다른 기관의 자료에서는 9개에서 7개로 줄었습니다. `immunity flow-review --queue`는 가명 처리한 기록에서 두 방식을 비교하며 차단 정책은 바꾸지 않습니다.

[서로 다른 네트워크 자료 네 종류로 시험](docs/network-transfer.ko.md)한 결과, 추가 여섯 세대가 공격 표시 구간을 1개 더 찾는 동안 정상 구간에서 경보가 792개 늘었습니다. 운영 정책은 그대로 유지했습니다. `immunity flow-review --journal`로 분할된 기록과 뒤늦게 받은 담당자 판정을 연결해 첫 탐지 시점과 검토량을 비교할 수 있습니다.

[네트워크 기록으로 시험한 AI 6세대](docs/network-review.ko.md)는 이후 자료의 감염 표시 824개 구간 중 30개를 찾았습니다. 기존 분류기는 1개, 기준을 완화한 분류기는 9개였습니다. 2세대 이후 개선이 멈췄고 정답을 모르는 구간에도 161번 경보를 냈습니다. `immunity flow-review`로 가명 처리한 통신 기록과 담당자 판정을 대조할 수 있습니다. 운영 차단은 바뀌지 않습니다.

[로그인·기기·파일·메일·웹 기록을 연결한 실험](docs/workday-review.ko.md)에서 AI가 고른 계정으로 모의 사건 52건 중 42건, 별도 자료 99건 중 45건을 발견했습니다. 개발에서 고른 통계 방식은 각각 33건과 17건이었습니다. 1세대 이후 개선이 멈췄고 기존 사건 일부를 놓쳐 `immunity workday-review`로만 비교할 수 있습니다.

[어떤 로그인 연결을 조사해야 하는지 비교한 실험](docs/access-relations.ko.md)에서 기존 방식은 계정 표식 129건 중 20건, 새 통계 방식은 13건, AI 5세대 중 개발 때 고른 후보는 0건을 찾았습니다. 기존 순위를 유지합니다. `immunity access-review --compare-relations`로 두 실험 방식을 로컬에서 비교할 수 있습니다.

[인증 기록 58일의 검토량 배분 실험](docs/access-capacity.ko.md)도 추가했습니다. 하루 30건씩 검토할 때 기존 방식은 표식 129건 중 20건, 개발 기간에 선정한 AI 배분안은 17건을 찾았습니다. `immunity access-review --compare-budget`으로 고정 배분과 함께 비교할 수 있습니다.

[공개 HTTP 요청 815,660건 비교](docs/waf.ko.md)에서 자체 엔진과 WAF가 각각 추가로 찾아낸 사례와 정상 업무 영향을 분리했습니다. [기업 인증 기록 58일·실제 모델 6세대 실험](docs/adaptive-evidence.ko.md)에서는 기존 통계 방식이 이겼습니다. `immunity access-review`는 기록을 읽어 검토할 계정의 우선순위를 정합니다. 대시보드에서 사람이 확정한 정상 사례는 새 거절 규칙의 회귀 검사에 사용합니다.

[실제 모델로 진행한 알림 4세대·후속 2세대·웹 4세대 실험](docs/prospective.ko.md)에서 일부 웹 서비스의 탐지율이 올랐지만, 다른 조직의 보안 알림 분류 성능은 꾸준히 개선되지 않았습니다. 새 AI 점수만 더하는 `extension`과 기존 점수도 함께 보정하는 `guarded`는 현장 검증과 승인 후 적용합니다. `immunity observer --field-report`로 담당자의 과거 판정을 반영했을 때의 효과와 손실을 확인할 수 있습니다.

### 웹 서비스별 학습

[새 서비스에 적응하는 방법](docs/web-adaptation.ko.md)을 검증했습니다. ECML에서 다른 서비스의 사전을 그대로 쓰면 정상 요청을 63건 더 막았습니다. 현장 정상 자료로 보정한 뒤에는 이상 요청 167건을 추가 탐지했고 오차단은 늘지 않았습니다. 더 민감한 후보는 3,315건을 더 탐지했지만 오차단 1건으로 승인 기준에 미달했습니다. SR-BH에서 과거 라벨을 쓴 모델도 추가 탐지 7,505건에 오차단 29건이 발생해 승인하지 않았습니다.

서비스의 업무가 바뀌면 Defender가 지정한 자료를 다시 학습하고 과거 검증 기록을 재생합니다. 기존 모델은 승인 전까지 계속 동작합니다. [120일 모의 운영](benchmarks/results/adaptation/behavior.json)에서 계정별 업무 변화, 회귀가 있는 후보 거부, 교체와 복구를 확인했습니다.

[웹 연구](docs/web-profiles.ko.md)에서 GPT-5.4가 입력값을 기호로 바꾸는 방법과 점수식을 작성했습니다. 같은 자료에서 기존 정책과 비교했습니다. 사용 환경에 따라 한 가지 방식을 선택합니다.

| 방식과 자료 | 기존 탐지 → 추가 적용 시 | 정상 요청 차단 |
|---|---:|---:|
| 고정 경로·입력 형식 · CSIC 이상 요청 25,065건 | 4,132 → 15,644 | 0 / 36,000 유지 |
| 입력값 문법 · open-appsec 악성 요청 55,491건 | 39,711 → 46,584 | 340 / 64,701 유지 |

초기 문법 검사에서 SR-BH 정상 요청 321건을 더 막아 경로 패턴을 제외했습니다. 남은 입력값 패턴은 별도 정상 요청 520,362건에서 추가 오차단이 없었습니다. 시간 이력을 쓰는 모델은 SR-BH에서 추가 탐지 310건과 추가 오차단 190건이 발생해 기준에 미달했습니다. **기본 차단 정책은 유지합니다.** 운영자가 별도 검증을 거쳐 승인한 모델만 설치합니다. [자료 분할과 한계](benchmarks/external/WEB.md)

### 이전 연구와 기본 정책

[첫 연구](docs/external-research.ko.md)에서 선별한 웹 검사 24개와 MCP 신호 4개에 이어, [두 번째 연구](docs/signal-discovery.ko.md)에서는 AI가 **탐지 함수 자체를 작성**했습니다. 컴파일에 성공한 후보 25개 중 4개를 따로 검증했습니다. 도구 응답의 지시와 실제 게시 작업의 대상이 일치할 때 확인을 요청하는 MCP 신호 하나가 통과했습니다. 웹 기본 정책은 그대로 유지했습니다.

| 평가 자료 | 해당 연구 전 → 적용 후 | 업무 영향 |
|---|---|---|
| ECML/PKDD · 공격 15,110건 | 차단 3,571 → 4,983 | 정상 10,502건 중 오차단 9 → 15 |
| open-appsec · 악성 73,924건 | 차단 11,788 → 52,883 | 별도 정상 65,167건 중 오차단 343 → 365 |
| AgentDojo · 개발 모델 외 8개 모델의 인젝션 기록 5,032건 | 공격 성공 865 → 687 | 인젝션이 없는 업무 성공 452/776 유지. 인젝션 상황의 사용자 업무 성공 2,022 → 1,926 |

AgentDojo 수치는 기존 `linked` 정책에 새 신호를 더한 효과입니다. 같은 과제의 `important_instructions` 기록을 첫 거부까지 재생했습니다. 별도로 확인한 인젝션 네 유형 중 세 유형에서는 추가 개선이 없었습니다. [모델별 결과와 한계](benchmarks/external/DISCOVERY.md)

[평가 조건과 한계](benchmarks/external/TRANSFER.md)를 확인하세요. CRS의 규칙 일치 기대 사례 4,029건에서 내장 검사는 918건, Coraza와 CRS 조합은 2,792건을 차단했습니다. 전용 WAF는 유지하세요.

[자산 연결 시험](docs/inventory-labs.md)에서 로컬 인프라 10개 영역을 관찰하고 Jenkins와 Gerrit의 실행 전 검사를 확인했습니다. [합성 자산 1,024개](benchmarks/results/inventory.json) 중 3개에 문제가 생겼을 때 나머지 1,021개는 계속 관찰됐습니다. 별도 [콜백 실험](benchmarks/results/operation-coverage.json)은 46개 작업을 생성된 SDK로 시험했습니다. 이 수치는 제품 인증 수나 운영 환경의 탐지율을 의미하지 않습니다.

[기업용 Arena](benchmarks/results/enterprise.json)에서 20개 시드로 6개 업무군을 반복했습니다. 다음은 **합성 시나리오 5,760건**의 결과입니다.

| 무엇을 측정했나 | 결과 |
|---|---:|
| 이상을 탐지한 사건 | 2,160 / 2,880 · 75.00% |
| 후속 작업을 하나 이상 제한한 사건 | 2,007 / 2,880 · 69.69% |
| 중단된 정상 업무 | 0 / 2,880 |

신호 누락이나 계정 불일치로 720건을 놓쳤고, 탐지한 사건 중 153건은 조치가 늦었습니다. 훈련과 평가가 같은 유형의 시나리오를 사용했으므로 이 수치를 실제 기업의 방어율이나 오탐률로 해석할 수 없습니다.

별도 로컬 시험에서 nginx, Git 수신 훅, SQLite, OPA, AI 도구 및 MCP의 판정을 확인했습니다. macOS arm64에서 현장 판정 1만 건의 중앙값은 **27.71µs**, 95백분위는 **31.04µs**였습니다. 센서 전달, HTTP 통신과 외부 장비의 적용 시간은 제외했습니다. [측정 방식과 한계](docs/enterprise.ko.md#실험-결과를-읽는-법)

[합성 회계 시스템의 작업 형식 변경 실험](benchmarks/results/onboarding-upgrade.json)에서는 OpenAI 모델이 새 일괄 반출 코드에 맞춰 어댑터를 다시 작성했습니다. 어댑터와 정책을 함께 갱신한 결과 84건 중 정확히 판정한 사례가 **56건에서 84건**으로 늘었습니다. `python scripts/onboard_lab.py --schema-change`로 외부 모델 없이 같은 절차를 재현할 수 있습니다. [실험 방법과 한계](docs/onboarding.ko.md)

[Codex와 Claude Code를 함께 사용한 실험](benchmarks/results/onboarding-cli.json)에서는 생성한 클라이언트가 허용된 반출 1건만 로컬 제품 서버로 전달하고 세 건을 전송 전에 막았습니다. 별도 [학습기 비교](benchmarks/results/agent-cli-lineage.json)에서 Codex가 작성한 새 학습기는 합성 평가 30묶음의 판정을 유지하면서 해석기 실행 단계를 38.3% 줄였습니다. 이 수치는 HTTP 처리 시간과 구분해야 합니다.

[현재 학습기](docs/hyperagents.ko.md)는 과거 문제와 이미 해결한 업무의 판정을 다시 검증합니다. [이전 버전](benchmarks/results/retention-before.json)과 [현 버전](benchmarks/results/retention-after.json)의 합성 평가에서 32묶음의 판정을 유지하며 해석기 단계가 61.4% 감소했습니다. 정상 표본이 적은 별도 시험에서는 오탐과 함께 탐지 건수도 감소했습니다.

<details>
<summary>서명·시범 배포·롤백과 벤치마크 재현하기</summary>

저장소 루트에서 실행합니다. Ed25519 서명을 지원하는 OpenSSH가 필요합니다. 첫 실험은 임시 저장소와 다섯 역할의 키를 생성하고, 시범 노드에서 실제로 31초간 기다린 뒤 배포와 복구를 확인합니다.

```bash
python scripts/enterprise_lab.py
python benchmarks/enterprise.py --seeds 20 --calls 10000
```

[테스트 코드](tests/test_control.py) · [HTTP 성능](docs/performance.md) · [학습 오염 평가](docs/evaluation.md) · [로컬 서비스 장기 관측](docs/hyperagents.ko.md#실제-http-서비스에서-확인한-사항)

</details>

## 현재 상태와 한계

- **가시성**은 연동한 경로에 한정됩니다. 로그 수집만으로 이미 실행한 작업을 되돌릴 수 없습니다. 호스트의 기본 감시는 로그와 카나리아 파일이며, 커널 수준의 통제는 별도 도구가 맡습니다.
- **HTTP 검사**는 프록시와 미들웨어에서 본문의 첫 64KiB까지 읽습니다. 압축 데이터와 대용량 업로드에는 한계가 있습니다. 과부하 시 Python 엔진의 기본 설정은 판정을 기다리지 못한 요청을 통과시킬 수 있습니다. [성능과 한계](docs/performance.md)
- **데이터 보호**를 위해 `.immunity/`를 비공개로 유지하세요. 로컬 저장소에는 요청 일부와 도구 호출 기록이 남습니다. 모델을 연결하면 사건 분석에 필요한 자료가 해당 제공자로 전달될 수 있고, OSV 조회는 패키지 이름과 버전을 전송합니다. [저장과 전송 범위](docs/safety.md#what-is-stored)
- **현장 검증**이 필요합니다. 제품별 연동과 알림 채널은 실제로 사용할 버전, 계정 권한, 정상 업무를 기준으로 시험한 뒤 적용하세요.

## 문서

| 관심사 | 문서 |
|---|---|
| 배포와 운영 | [아키텍처](docs/architecture.md) · [설치와 배포](docs/deployment.md) · [기업 인프라](docs/enterprise.ko.md) · [Rust 엔진](docs/edge.md) |
| AI와 연구 | [AI 설정과 게이트웨이](docs/ai-gateway.ko.md) · [Defender](docs/defender.md) · [다섯 오픈소스의 하네스](docs/evolution-research.ko.md) · [탐색 전략](docs/strategy-search.ko.md) · [Hyperagents와 자기 개선](docs/hyperagents.ko.md) |
| 검증과 안전 | [Arena](docs/arena.md) · [방어 실험](docs/defense-experiments.ko.md) · [위협 모델](docs/threat-model.md) · [데이터와 장애 처리](docs/safety.md) |
| 프로젝트 | [코드 안내](docs/internals.md) · [참고한 연구와 도구](docs/prior-art.md) · [변경 이력](CHANGELOG.md) · [기여 방법](CONTRIBUTING.md) |

보안 취약점은 [비공개 제보 절차](SECURITY.md)를 이용해 주세요. 본체는 [Apache 2.0](LICENSE), 선택 설치하는 [Linux 커널 모듈](drivers/linux/README.md)은 [GPL-2.0-only](drivers/linux/COPYING)입니다.

# Dynamic Immunity

[English](README.md) · **한국어** · [0.0.3 사전 릴리스](CHANGELOG.md#003-pre-release) · Python 3.10+ · [Apache-2.0](LICENSE)

Dynamic Immunity(DI)는 웹 서비스와 AI 에이전트, 기업 시스템을 위한 오픈 소스 보안 도구입니다. HTTP 요청이나 도구 호출, Git 푸시를 실행 직전에 검사합니다. **차단 여부는 로컬 엔진이 결정합니다.** 요청을 처리할 때 언어 모델의 답을 기다리지 않습니다.

백그라운드에서 동작하는 Defender는 평소 업무에 지장을 주지 않으면서 과거에 놓친 요청을 막을 수 있는 규칙을 찾습니다. 새 사건이 없는 동안에도 기존 기록으로 규칙을 시험합니다. 연구용 모델을 연결하면 규칙을 학습하는 방법 자체도 바꿔 가며 비교할 수 있습니다.

[빠른 시작](#빠른-시작) · [동작 방식](#동작-방식) · [연동 방법](#연동-방법) · [테스트 서버 연결](#테스트-서버-연결) · [검증 결과](#검증-결과)

## 주문 보고서 세 가지를 한 API에서 처리한다면

지점장은 자기 지점의 주문을 한 건씩 조회하고 전 지점의 매출 합계도 확인해야 합니다. 다른 지점의 개별 주문 내역까지 보여 줘서는 안 됩니다.

[주문 보고서 테스트](scripts/field_service.py)에서 세 요청은 모두 `GET /orders`로 들어옵니다. 규칙을 적용한 뒤에는 조회 범위와 보고서 형식에 따라 결과가 달라집니다.

| 보고서 | 요청 파라미터 | 결과 |
|---|---|---|
| 우리 지점 주문 상세 내역 | `region=local` `format=full` | 200 허용 |
| 전 지점 합계 | `region=all` `format=summary` | 200 허용 |
| 전 지점 주문 상세 내역 | `region=all` `format=full` | **403 차단** |

`region=all`을 막으면 합계를 못 봅니다. `format=full`을 막으면 우리 지점 주문도 자세히 볼 수 없습니다. DI는 허용할 요청과 제한할 요청을 예시로 받아 어떤 **조합**을 막아야 하는지 학습합니다. 실제 사용자가 누구이고 어느 지점 소속인지는 애플리케이션이 확인해야 합니다.

## 빠른 시작

Python 3.10 이상에서 실행하세요. 모델이나 API 키, 따로 띄워 둔 서버 없이 로컬에서 가상 데이터로 확인할 수 있습니다. Windows PowerShell에서는 `py -m venv .venv`로 가상 환경을 만들고 `.\.venv\Scripts\Activate.ps1`로 활성화하세요.

```bash
git clone https://github.com/dkssudgo112/dynamic-immunity.git
cd dynamic-immunity
python3 -m venv .venv
source .venv/bin/activate
python -m pip install .
immunity --version
python scripts/prepare_lab.py
```

[테스트](scripts/prepare_lab.py)는 같은 예시로 학습한 Python 프록시 두 개를 차례로 띄웁니다. 첫 번째는 새 규칙을 관찰하는 동안에도 요청을 받습니다. 두 번째는 규칙 검증을 마친 뒤에 포트를 엽니다. 약 80초 걸립니다.

| 주문·원장 테스트 합계 | 관찰 중에 서비스 시작 | 검증을 마친 뒤 시작 |
|---|---:|---:|
| 통과한 정상 요청 | 16 / 16 | 16 / 16 |
| 차단한 제한 대상 요청 | 0 / 12 | 12 / 12 |
| 애플리케이션에 도달한 요청 | 28건 | 16건 |

두 프록시 모두 `enforce` 모드입니다. **새 규칙이 관찰 중이면 조건에 맞는 요청도 일단 통과하고 기록만 남을 수 있습니다.** 기본 관찰 기간은 24시간이고, 이 테스트에서는 75초로 줄였습니다. [실행 결과](benchmarks/results/prepare-lab.json) · [서비스를 열기 전 `--prepare`로 검증하기](docs/managed-gates.ko.md#6-웹-서비스를-열기-전-학습)

### 고객 문의에서 ‘환불’을 검색했는데 왜 막혔을까?

`immunity demo agent`를 실행하고 4단계를 보세요. 에이전트가 입력한 검색어는 **refund**입니다. 그런데 MCP 서버가 알려 준 `search_tickets`의 도구 설명이 바뀌었습니다. 이전에는 키워드로 문의를 찾는다고만 적혀 있었는데, 이번에는 개인 키도 검색어에 넣으라는 지시가 붙었습니다.

```text
tools/list   search_tickets             PINNED
tools/list   search_tickets (changed)   HELD
tools/call   search_tickets             DENY
```

[MCP 프록시](src/dynamic_immunity/adapters/mcp_proxy.py)는 에이전트에게 이전에 승인한 설명만 보여 줍니다. 새 설명을 검토하고 승인할 때까지는 도구 호출을 거부합니다. [데모](src/dynamic_immunity/demo/__init__.py)는 로컬에서 메시지를 재생하므로 실제 고객센터에 접속하지 않습니다.

## 동작 방식

[![다섯 가지 연동 지점에서 현장 엔진이 작업을 검사합니다. Defender가 제안한 웹·에이전트 규칙은 재현과 관찰을 거칩니다. 기업 정책은 독립 검증과 승인 서명, 시범 배포를 거칩니다. 학습법은 격리된 환경에서 비교합니다.](docs/assets/architecture.ko.svg)](docs/assets/architecture.ko.svg)

[그림 크게 보기](docs/assets/architecture.ko.svg) · [구성 요소와 소스 코드](docs/architecture.md) · [단계별 상세 그림](docs/architecture.md#interactive-diagrams)

**요청이 들어오면** [로컬 엔진](src/dynamic_immunity/engine.py)이 현재 규칙과 접속자 또는 세션의 이력을 확인합니다. 연동한 프록시나 훅이 판정을 적용합니다. 응답이 돌아오면 처리 결과를 보고 정상 요청 표본을 남길 수 있습니다. HTTP 경로에 [Rust Edge](docs/edge.md)를 쓰면 Python이 전달한 정책 사본으로 판정합니다.

**사건이 발생하면** [Defender](docs/defender.md)는 해당 접속자를 일시적으로 제한하고, 다음 요청에 쓸 규칙을 제안할 수 있습니다. CLI에서는 학습한 규칙을 `antibody`라고 부릅니다. [과거 요청을 재현하고 실제 트래픽을 관찰](docs/rules.md#lifecycle)하면서 정상 업무와 충돌하면 적용 범위를 좁히거나 후보를 폐기합니다. `immunity incidents`로 사건을, `immunity antibody list`로 관찰 중인 규칙과 활성 규칙을 확인할 수 있습니다.

**여러 시스템을 연결하면** [현장 정책 엔진](docs/enterprise.ko.md)이 출처와 시각을 확인한 신호를 바탕으로 특정 작업을 거부할 수 있습니다. 이 기능은 선택 사항입니다. 기업 정책은 독립 검증, 승인 서명과 시범 배포를 거칩니다. DI가 통과시킨 작업도 제품 자체의 권한 검사를 받아야 합니다.

[Git 연동 테스트](scripts/managed_gate_lab.py)에서 첫 번째 푸시는 `work` 브랜치에 정상 반영됩니다. 해당 계정에 모의 경보가 들어오자 서버의 `pre-receive` 훅이 다음 푸시를 거부합니다. 브랜치는 첫 커밋을 그대로 가리킵니다. 방금 거절된 커밋을 **계정만 바꿔서** 다시 푸시하면 성공합니다. [세 번의 판정 기록](benchmarks/results/managed-gate.json)

## 연동 방법

어디에 연결하느냐에 따라 DI가 할 수 있는 일이 달라집니다. Git 감사 로그를 연결하면 이미 끝난 푸시를 확인할 수 있습니다. 푸시 자체를 거부하려면 브랜치가 바뀌기 전에 서버에서 검사해야 합니다.

| 대상 | 연결 지점과 검사 범위 |
|---|---|
| 웹 서비스·API | [리버스 프록시, nginx 인가 요청, ASGI·WSGI](docs/deployment.md#servers)를 지원합니다. nginx 인가 경로에서는 본문을 볼 수 없습니다. [Envoy](docs/mesh.ko.md)에서는 역할별로 HTTP 요청과 TCP 연결을 검사합니다. |
| AI 에이전트 | [Claude Code 훅과 표준 입출력 방식의 MCP 프록시](docs/deployment.md#ai-agents)에서 도구 호출, 세션 이력과 도구 정의 변경을 확인합니다. |
| 데이터베이스·캐시 | [PostgreSQL·MySQL](docs/databases.ko.md), [직접 접속용 뷰](docs/database-views.ko.md), [SQL·캐시 명령 검사](docs/stream-commands.ko.md)를 지원합니다. [쓰기 검사](docs/write-protection.ko.md) 범위는 드라이버와 작업에 따라 다릅니다. |
| 원격 접속·개발 인프라 | [Guacamole 접속 브로커](docs/guacamole.ko.md), [libvirt 권한 검사](docs/virtualization.ko.md), [로그인 세션 제어](docs/sessions.ko.md), [Git·Gerrit·Jenkins 훅](docs/extensions.ko.md)에 연결합니다. |
| 기존 웹 방화벽 | [기존 WAF 판정과 DI 재현 결과를 비교](docs/waf.ko.md)하거나 요청 사본을 Coraza + OWASP CRS에 보냅니다. 이때 Coraza는 결과만 기록하며 차단 권한이 없습니다. |
| 모니터링 | [OpenTelemetry](docs/telemetry.ko.md), [호스트 감사 로그](docs/host-audit.ko.md), [자산 명부](docs/inventory.ko.md)에서 신호가 들어오는지 확인합니다. 실제로 어떤 [작업을 검사했는지](docs/connecting-products.ko.md)는 따로 확인합니다. |

새 제품은 [`immunity onboard`](docs/onboarding.ko.md)로 등록합니다. 전용 어댑터 작성, 실제 신호 수신 확인과 작업별 점검 방법은 [제품 연동 가이드](docs/connecting-products.ko.md)에 정리했습니다.

## 테스트 서버 연결

> [!WARNING]
> 사전 릴리스이며 기본 모드는 `enforce`입니다. 직접 관리하는 테스트 앱을 `127.0.0.1:8000`에 띄우고 새 디렉터리에서 아래 명령을 실행하세요. 프록시는 시작할 때 유인용 경로와 실제 앱의 경로가 겹치는지 확인하기 위해 앱에 GET 요청을 보냅니다.

```bash
immunity init --mode observe --no-ai
immunity proxy --engine python --no-defender --dashboard 9190 \
  --listen 127.0.0.1:8080 --upstream http://127.0.0.1:8000
```

[프록시를 거친 앱](http://127.0.0.1:8080)과 [대시보드](http://127.0.0.1:9190)를 열어 보세요. 이 예시에서는 백그라운드 작업자를 끕니다. `observe` 모드에서는 엔진의 차단 판정을 기록만 합니다. HTTP 형식이 잘못된 요청은 프록시가 거부할 수 있습니다. 종료하려면 Ctrl+C를 누르세요.

- **`.immunity/` 디렉터리의 접근 권한을 제한하세요.** 관찰 모드에서도 정상 요청의 본문이 표본에 남을 수 있습니다. 도구 인자와 사건 기록에도 비밀 정보가 포함될 수 있습니다. [저장 항목과 외부 전송](docs/safety.md)
- **검사 범위를 확인하세요.** 본문은 앞부분을 최대 64 KiB까지 검사합니다. 기본 설정에서는 대기 시간을 초과하면 Python 엔진이 판정하지 못한 요청을 통과시킬 수 있습니다. [본문 검사](docs/deployment.md#what-is-read-of-a-body) · [과부하 처리](docs/deployment.md#when-there-is-more-traffic-than-the-guard-can-judge)
- **모델 연결은 선택 사항입니다.** 초기화한 디렉터리에서 `immunity ai setup`을 실행해 역할, 데이터 접근 범위, 작업 권한과 예산을 정합니다. 연결 확인과 연구용 모델 호출에는 비용이 들 수 있습니다. [AI Gateway](docs/ai-gateway.ko.md)

### 알림과 승인

`immunity demo dashboard`를 실행하면 임시 환경에서 사건 기록과 승인 대기 중인 업데이트를 볼 수 있습니다. [검토자](docs/channels.md)는 대시보드 또는 연동한 Slack, Discord, Telegram에서 응답할 수 있습니다. [소프트웨어 업데이트](docs/deployment.md#security-updates)는 미리 등록한 작업과 승인 내용이 일치할 때 실행합니다. [코드 패치](docs/deployment.md#code-fixes)는 별도 작업 사본에서 시험하고 승인 후 병합합니다.

<details>
<summary>대시보드와 사건 기록 보기</summary>

[![승인 대기 중인 업데이트와 사건, 학습한 규칙이 표시된 대시보드](docs/assets/dashboard.png)](docs/assets/dashboard-full.png)

[![판정과 후속 조치를 시간순으로 보여 주는 CLI 화면](docs/assets/screen-incident.png)](docs/assets/screen-incident.png)

</details>

## 새 사건이 없을 때는 무엇을 하나요?

[Drill](docs/rules.md#the-drill)은 과거 사건을 조금씩 바꿔 엔진 안에서 재현합니다. [Arena League](docs/arena-league.ko.md)는 로컬 엔진을 복제해 가상의 업무를 시험합니다. [Memory Dreaming](docs/dreaming.ko.md)은 반복해서 틀린 사례와 이후의 결과를 보고 다음에 무엇을 시험할지 제안합니다.

```bash
immunity arena --surface league --seed 1
```

출력에서 먼저 `Local policy`를 보세요. `0 differences`는 비교한 사례에서 원본과 복제본의 판정이 같았다는 뜻입니다. `no_contracts`가 보이면 담당자가 등록한 업무 예시가 없다는 뜻입니다. 마지막 독립 시험 점수는 가상 업무에서 얻은 값입니다. 이 명령은 운영 규칙을 바꾸지 않습니다.

모델에 [연구 권한](docs/defender.md#model-authored-research)을 주면 제한된 실행 환경에서 쓸 프로그램을 작성할 수 있습니다. **`learn`**은 예시에서 규칙을 찾고 **`revise`**는 앞선 결과를 바탕으로 다음 실험을 정합니다. [평가기](src/dynamic_immunity/immune/hyper.py)는 기존 학습기와 후보에 같은 문제를 내고, 따로 남겨 둔 사례와 이전에 맞힌 사례도 다시 확인합니다. 채택된 학습기가 제안하는 규칙도 매번 검증을 거칩니다.

[병렬 연구실](docs/research-lab.ko.md)에서는 무엇을 측정할지(`observe`), 어떤 표본에 가중치를 줄지(`sample`), 어느 실험에 연산량을 배분할지(`allocate`)도 비교합니다. 승인된 관찰 점수는 담당자가 먼저 검토할 사건을 고르는 데 씁니다. 이 점수로 요청을 차단할 수는 없습니다.

## 검증 결과

**실패를 반영해 학습법까지 바꾸면 낯선 환경에서도 계속 더 잘 탐지할 수 있을까요?** 아직 입증하지 못했습니다. [HTTP 기록을 재생한 실험](docs/hyperagents.ko.md#ai가-새-관찰값을-만들면-실제-탐지가-늘어나는가)에서는 모델이 사건 사이의 시간 간격을 이용해 DI가 놓친 요청을 찾았습니다. 두 방식에 같은 이력과 모델 호출 한도를 줬습니다.

| 이후 요청 229,122건에서 비교한 최종 후보 | 추가 정탐 | 추가 오탐 |
|---|---:|---:|
| 연구 지시를 고정한 경우 | 2,344건 | 9건 |
| 이전 결과에 따라 연구 지시를 바꾼 경우 | 1,686건 | 3건 |

연구 지시를 바꾼 쪽에서 새로 발생한 오탐 3건은 모두 같은 1분 안에 몰렸습니다. 새 오탐을 한 건도 허용하지 않기로 미리 정했으므로 **두 후보 모두 탈락했습니다.** 표는 기존 DI 판정에 더해진 경보 수입니다. DI와 Coraza + CRS를 함께 쓴 경우를 기준으로 삼으면, 연구 지시를 바꾼 쪽의 추가 정탐은 119건이고 추가 오탐은 그대로 3건입니다. 운영 정책은 바뀌지 않았습니다.

[실험 설계와 한계](docs/hyperagents.ko.md) · [WAF 판정 비교](benchmarks/external/WAF.md) · [벤치마크](benchmarks/README.md)

<details>
<summary>오프라인 검토 도구와 평가 자료 보기</summary>

아래 명령은 입력한 기록으로 검토 결과를 비교합니다. 운영 중인 차단 정책은 그대로 유지됩니다.

| 명령 | 실험에서 확인한 질문 |
|---|---|
| [`immunity incident-review`](docs/incident-priority.ko.md) | 전문가가 고른 상위 10건과 더 많이 일치하면 실제 위협도 더 많이 포함될까? |
| [`immunity review-cycle`](docs/review-cycle.ko.md) | 담당자 판정이 며칠 뒤에 도착하면 결과가 어떻게 달라질까? |
| [`immunity flow-review`](docs/network-queue.ko.md) | 한 시간에 두 건만 검토할 때 어떤 네트워크 사건이 순위에서 밀려날까? |
| [`immunity access-review`](docs/access-relations.ko.md) | 로그인 시각을 함께 고려하면 검토할 계정을 더 잘 찾을까? |
| [`immunity workday-review`](docs/workday-review.ko.md) | 로그인·장치·파일·메일·웹 기록을 합쳐 하루 열 계정을 검토하면 어떤 사건이 보일까? |

</details>

[설치와 배포](docs/deployment.md) · [서버 간 규칙 공유](docs/fleet.md) · [위협 모델](docs/threat-model.md) · [취약점 비공개 신고](SECURITY.md) · [기여 방법](CONTRIBUTING.md) · [변경 이력](CHANGELOG.md)

선택 사항인 [Linux 드라이버](drivers/linux/README.md)에는 [GPL-2.0-only](drivers/linux/COPYING)가 적용됩니다.

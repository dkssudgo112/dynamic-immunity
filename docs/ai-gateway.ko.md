# AI 온보딩과 게이트웨이

[English](ai-gateway.md) · [모델 목록](../src/dynamic_immunity/defender/catalog.py) · [호출 정책](../src/dynamic_immunity/defender/gateway.py) · [터미널 시험](../tests/test_ai_gateway.py)

한 설치 홈에서 모델과 인증 방법을 **프로필**로 등록한다. 각 역할에 사용할 프로필과 대체 순서를 지정한다. 모든 권한과 한도는 해당 홈에 적용된다. 게이트웨이는 프로세스 안에서 호출을 중개한다. 별도 서버를 설치하거나 포트를 열 필요가 없다.

## 처음 연결하기

```bash
immunity init --ai
```

기존 홈은 `immunity ai setup`을 사용한다. 제품을 실행할 서비스 계정과 동일한 환경에서 진행한다. 여러 설치 홈을 사용한다면 모든 명령에서 `immunity --home /path/to/observer ai status`처럼 홈을 지정한다.

1. **전송 모드**를 선택한다. `local`은 숫자로 표시한 루프백 주소만 허용한다. 외부 API, 사내 원격 서버, 로그인형 CLI는 `routed`에서 명시적으로 지정한다. `off`는 프로필을 보존하고 모델 호출을 중지한다.
2. **제공자**를 선택한다. 설치된 CLI와 알려진 환경변수의 유무를 먼저 표시한다. `immunity ai catalog`는 네트워크나 모델을 사용하지 않는다.
3. **프로필 이름과 인증**을 정한다. 같은 제공자라도 업무용과 연구용으로 모델, 키, 권한, 예산을 분리할 수 있다.
4. **모델**을 선택한다. 모델 ID를 입력하거나 지원되는 API에서 `?`를 입력한다. `?`는 지정한 서버에 인증된 목록 요청을 보낸다. 계정에 모델 목록 권한이 없다면 ID를 직접 지정한다.
5. **역할, 도구 권한과 예산**을 정한다. 검토 화면에서 목적지, 전송 자료, 역할과 한도를 확인한다. 조사만 필요하면 `actions`에 `none`을 선택한다.
6. **연결 시험**을 선택하면 무작위 확인 문구를 보내 응답이 일치할 때만 새 설정을 저장한다. 실패하면 기존 설정을 보존한다. 새 모델과 유료 키를 사용하는 실제 요청이므로 비용이 발생할 수 있다. 명시적으로 시험을 생략한 프로필은 `unchecked`이며 역할이 허용되면 사용할 수 있다.

```bash
immunity ai status
immunity ai test all
immunity ai usage --days 7
```

`status`는 추론을 호출하지 않는다. `test all`은 모든 프로필에 새 시험을 요청한다. `verified`는 해당 프로필에서 성공한 응답을 확인했다는 뜻이다. 특정 업무의 정확도, 잔여 크레딧 또는 이후의 로그인 유효성은 별도다. 키가 바뀌면 다시 시험한다.

## 터미널에서 바로 설정하기

각 예시는 독립된 설치를 가정한다. 새 폴더에서 `immunity init`을 비대화형으로 실행하거나 설정을 건너뛰면 기본 모델 목록은 비어 있다. 내장 방어와 이미 검증된 학습기는 계속 동작한다.

**로컬 추론 서버**가 실행 중이라면 설치된 모델 ID를 사용한다.

```bash
immunity ai add workstation --provider ollama --model MODEL_ID \
  --mode local --roles triage,investigate,advisory --actions notify,propose --probe
immunity ai models workstation
```

**사내 게이트웨이**의 URL에는 API 접두사까지 넣는다. 예를 들어 `custom`은 `/chat/completions`를 이어 붙인다. TLS 인증과 신뢰할 인증서 설정을 확인한다. 임의 리디렉션을 따라가지 않는다.

```bash
immunity ai add internal --provider custom --url https://inference.example.org/v1 \
  --key-env CORP_AI_KEY --model MODEL_ID --mode routed \
  --roles triage,investigate,advisory,adapter --actions notify,propose --probe
```

**모델 연구와 독립 검토**를 분리하는 예시다. 각 프로필의 API 키는 미리 해당 실행 환경에 주입한다. `codex`는 해당 계정의 기존 CLI 로그인을 사용한다.

```bash
immunity ai add scientist --provider openai-responses --model gpt-5.4-mini \
  --key-env OPENAI_API_KEY --roles research --mode routed --probe
immunity ai add reviewer --provider anthropic --model MODEL_ID \
  --key-env ANTHROPIC_API_KEY --roles review,adapter_review --probe
immunity ai add developer --provider codex --roles adapter --probe
immunity ai route research scientist
immunity ai route adapter developer
```

신규 학습기 작성을 정기 실행하려면 `research` 역할과 학습 설정을 활성화하고 `immunity defender run`을 실행한다. 일반 방어 실험은 기본 6시간마다 예약된다. `immunity evolve --invent`는 즉시 한 연구 세대를 요청한다. 제안 코드는 제한된 해석기에서 평가하고 [이전 업무와 기업 시나리오](hyperagents.ko.md)를 재검증한다.

제품 등록에서 `--provider defender`를 지정하면 `adapter` 순서를 사용한다. `--reviewer reviewer`를 추가하면 `adapter_review`에 허용된 별도의 모델이 같은 검토 사례로 독립적인 해석기를 작성한다. 검토자를 선택할 때 동일한 주소와 모델을 다른 별칭으로 다시 지정할 수 없다. 제품별 `--model` 재정의는 관리 모드에서 거부한다. 제품 온보딩의 기본 작성기는 `local`이다.

## 인증 정보

| 선택 | 의미 |
|---|---|
| `--key-env NAME` 또는 `--auth env:NAME` | 매 요청에서 해당 환경변수만 읽는다. 키 값은 명령행에 넣지 않는다. |
| `--key-file /absolute/path` | POSIX에서 현재 사용자 소유이고 다른 사용자 접근이 없는 일반 파일 하나를 읽는다. 심볼릭 링크와 하드 링크를 거부한다. |
| `--auth dotenv:NAME:/absolute/path` | 같은 보호 조건의 환경 파일에서 단일 변수만 읽는다. 셸 실행과 변수 치환이 없다. |
| `--auth keyring:ID` | OS 자격 증명 저장소의 `dynamic-immunity` 서비스에서 해당 ID를 읽는다. |
| `--prompt-key` 또는 `--key-stdin` | 새 키를 비공개 저장소에 입력한다. POSIX의 기본은 설치 홈 아래 `ai-keys/`의 평문 파일이며 폴더 0700, 파일 0600이다. 암호화가 필요하면 `--storage keyring`을 선택한다. |
| `cli` | Codex, Antigravity, Gemini CLI의 로그인은 각 도구에서 진행한다. 세션 파일을 가져오지 않는다. Claude Code 자동 호출에는 전용 API 키가 필요하다. |
| `aws:PROFILE` | Bedrock은 AWS SDK의 명명된 프로필과 `--region`을 사용한다. |
| `--no-auth` | 숫자 루프백에서만 허용한다. 로컬 프록시가 요청을 어디로 전달하는지도 운영자가 확인한다. |

OS 저장소는 `python -m pip install -e '.[keyring]'`로 설치한다. 지원되는 네이티브 백엔드를 설정해야 한다. 마법사에서 `vault`를 선택하면 숨긴 입력으로 OS 저장소에 저장한다. Windows에서는 `--prompt-key`와 `--key-stdin`의 기본 저장소가 키링이다. Bedrock은 `python -m pip install -e '.[bedrock]'`가 필요하다.

```bash
immunity ai auth scientist --auth "dotenv:OPENAI_API_KEY:$HOME/.api-keys.env" --probe
immunity ai auth scientist --key-env SECONDARY_AI_KEY --append
immunity ai auth scientist --prompt-key --storage keyring --probe
```

`--append`를 생략하면 인증 참조 목록을 교체한다. 순서를 바꾸려면 `--auth`를 원하는 순서로 반복한다. 각 시도마다 예산을 확인한다. 인증 실패, 호출 제한, 일시 장애는 키별로 대기 시간을 적용한다. `ai test`는 명시적으로 다시 확인한다. `ai remove NAME`은 프로필과 역할 연결을 제거한다. 기존 파일과 키링 항목은 삭제하지 않는다. 키를 폐기할 때는 발급처에서도 회수한다.

## 데이터와 권한

<p align="center">
  <a href="assets/ai-gateway.ko.svg"><img src="assets/ai-gateway.ko.svg" alt="AI 게이트웨이가 사건 조사에 허용된 경로와 데이터 범위, 인증 정보, 예산을 확인한 뒤 모델을 호출합니다. 워커는 모델이 요청한 조치의 권한을 다시 확인합니다." width="100%"></a>
</p>
<p align="center"><sub>사건 조사 프로필에 자료 조회와 규칙 제안만 허용하고 접속자 격리 권한은 부여하지 않을 수 있다.</sub></p>

```mermaid
flowchart LR
    A[사건 · 권고 · 검증 · 연구] --> B[역할별 프로필 순서]
    B --> C[전송 모드와 데이터 권한]
    C --> D[인증 참조와 키별 상태]
    D --> E[공통 예산과 프로필 예산 예약]
    E --> F[CLI · 로컬 서버 · API]
    F --> G[응답 검증과 사용량 정산]
    G --> H[도구 권한 · 재생 검증 · 운영 승인]
```

| 역할 | 전송 범위 | 사용 지점 |
|---|---|---|
| `triage`, `investigate`, `review` | `events` | 관측한 사용자·요청·이벤트 표본과 규칙, 조사 도구 결과, 승격 검토, 소스 분석이 찾은 약점의 위치와 설명. `immunity experience`를 쓰면 정상 요청과 다른 서비스의 사례도 전달 |
| `advisory` | `advisories` | 권고문, 패키지·버전, 시스템 구성과 경로 일부 |
| `research` | `research` | 이전 프로그램, 합성 진단 문제, 점수와 제한된 집계 정보 |
| `adapter`, `adapter_review` | `examples` | 검토된 업무 사례를 변환한 수치와 필드 대응 관계 |
| `normal_check` | `synthetic` | 허용된 일반 클라이언트 프로필 목록 |
| `arena`, `demo` | `simulation` | 격리한 시뮬레이션과 데모 자료 |
| `survey` | `source` | 선택한 프로젝트의 소스와 설정 일부, 검토할 코드 수정안, 약점을 드러낸 요청 † |
| `patch` | `workspace` | 별도 Git 작업 공간에서 코드 수정, 약점을 드러낸 요청 †. 현재 Codex와 Claude Code에 한정한다. |

† 그 역할에 배정된 모든 프로필이 `events`도 볼 수 있을 때만 보낸다. 그렇지 않으면 페이지와 약점의 종류만 보낸다.

역할별로 명시한 순서 안에서만 대체 제공자를 선택한다. `route`에서 새 역할을 추가하려면 해당 데이터 범위가 이미 허용돼 있어야 한다. 원문이 들어가는 `events`와 `source`는 내부 식별자나 민감정보를 포함할 수 있다. 파일 묶음에서 대표적인 비밀 파일과 등록된 키 경로를 제외하지만 완전한 데이터 유출 방지 기능은 아니다. 설정 과정은 [소스 폴더](deployment.md#code-fixes)를 알려 줄 때만 `survey` 역할을 배정하고, `codex`와 `claude`에는 `patch`도 배정한다. API라면 점검에 필요한 만큼 공통 한도를 출력 16,384토큰, 입력 200,000바이트로 올린다. 저장하기 전에 보여 주는 설정에서 확인할 수 있다. `survey`에 `workspace`까지 허용하면 CLI가 작업 폴더를 직접 읽을 수 있다. 이 경우 파일 묶음의 제외 규칙은 적용되지 않는다. 전용 계정과 접근 범위를 제한한 작업 공간을 사용한다.

```bash
immunity ai edit reviewer --allow events,examples,research
immunity ai route research scientist reviewer
immunity ai route review
immunity ai edit scientist --model ANOTHER_MODEL --probe
immunity ai off
immunity ai policy --mode routed
```

`route review`처럼 대상 목록을 생략하면 해당 역할을 끈다. 검토가 필요한 운영 환경에서는 두 번째 모델과 검토 경로를 유지한다. 역할이 있는 상태에서 검토가 불가능하면 해당 규칙의 승격을 보류한다. `--actions notify,propose,contain`은 순서대로 AI 알림·승인 요청, 방어 후보 제안, 사용자 격리·감시·일시적 민감도 상향 등을 허용한다. 역할이 주는 고유 작업과 별개로 조사 도구를 제한한다. 자동 시스템 경보, 관리자 승인과 서명, 현장 정책의 기존 권한 검사는 계속 유지된다.

## 비용과 기록

```bash
immunity ai policy --daily-usd 20 \
  --max-input-bytes 64000 --max-output-tokens 2048
immunity ai edit scientist --input-per-million 1 --output-per-million 4 --daily-usd 2
immunity ai usage --days 30
immunity ai policy --clear daily_tokens
```

가격은 계산 방식 예시이며 실제 요금표는 운영자가 입력한다. API는 입력·출력 100만 토큰당 달러 금액 또는 `--flat-usd`로 요청당 예산을 정한다. CLI는 호출당 금액만 지원한다. 예상 토큰 수는 입력 UTF-8 길이에 여유량을 더하고 지정한 출력 상한을 사용한다. 실제 사용량이 있으면 정산한다. 응답이 없거나 사용량을 알 수 없으면 예약값을 유지한다. CLI에 토큰 한도를 적용하면 검증 불가능한 요청으로 거부한다. 금액 한도가 있고 가격 정보가 없거나 해당 범위에서 이미 미산정 호출이 발생했다면 호출을 거부한다. 비용을 엄격하게 관리하려면 첫 시험 전부터 가격을 입력한다.

시간대는 UTC다. 기본값은 요청 하나에 입력 128,000바이트, 출력 4,096토큰이고 하루 한도는 없다. 설정할 때 하루 금액 상한을 묻는다. 횟수나 토큰으로 제한하려면 `--daily-calls`나 `--daily-tokens`를 쓴다. CLI 내부 작업과 파일 열람, 실제 공급자의 과금 규칙은 이 수치와 다를 수 있다. **발급처의 과금 상한도 별도로 설정한다.** 호출별 기록은 `immunity.db.ai`에 최대 90일 범위로 관리한다. 프롬프트, 응답 원문과 키 값은 사용량 원장에 기록하지 않는다. 이벤트와 승인 이력은 제품의 별도 저장소에 남을 수 있다.

대시보드와 Prometheus의 `immunity_ai_daily_*`에서 일별 호출·거부·추정 토큰·가격 미지정 건수와 계산 금액을 확인한다. `defender.daily_runs`와 연구, 어댑터 작성기별 한도는 직접 지정했을 때만 적용된다.

## 이전 설정과 적용 범위

- 설정 위치는 설치 홈의 `config.json` 안 `defender.gateway`다. 저장 전의 다른 설정을 유지하며 원자적으로 교체한다. 이미 실행 중인 작업자는 변경을 확인하면 새 추론 요청을 거부한다. 설정을 반영하려면 해당 작업자를 재시작한다. 이미 전송된 요청은 취소되지 않는다.
- 이전 설치에서 `gateway`가 없고 `providers`가 `["auto"]`이거나 누락되면 기존 자동 탐색 방식을 유지한다. `providers: []`는 자동 선택을 끈다. `ai setup` 또는 `ai add` 후에는 등록한 프로필과 역할만 사용한다. 이전에 쓰던 다른 모델도 각 역할에 등록한다.
- `ai off`는 해당 설치 홈에서 제품이 시작하는 AI 호출을 중지한다. 외부 에이전트가 사용자 지시로 실행하는 스킬, 별도 프로세스의 다른 설치 홈, OSV 조회와 메시지 발송까지 차단하지는 않는다.
- `local`은 게이트웨이의 직접 목적지를 제한한다. 조직 내부의 원격 HTTPS 서버에는 `routed`에서 사내 프로필만 등록한다. 외부망 차단은 별도로 관리한다.

[실제 확인 문구 시험](../benchmarks/results/ai-gateway-live.json)과 [키 전환·한도 시험](../benchmarks/results/ai-gateway-lab.json)을 구분했다. `PYTHONPATH=src python scripts/ai_gateway_lab.py`는 모의 서버로 후자를 재현한다. 모든 제공자의 실제 계정과 모델을 검증한 것은 아니다.

# AI로 처음 보는 제품의 연동 코드 만들기

[등록과 서명 절차](onboarding.ko.md) · [실제 CLI 실험 기록](../benchmarks/results/onboarding-cli.json) · [코드 생성기](../src/dynamic_immunity/onboarding/kit.py) · [English](onboarding.md#generate-a-product-client)

[플러그인과 OAuth 운영 가이드](extensions.ko.md)에서 Git·Gerrit·Jenkins, 독자적인 바이너리 규격, 동적 API와 Linux 연동 방법을 확인할 수 있다.

감사 로그에는 `scope`와 `pathway`가 남지만, 실제 반출 API는 `report.range`와 `report.approval`을 받는다고 하자. 차단하려면 요청을 보내기 전에 두 표현을 연결해야 한다. 이 작업을 자동화한다.

| 결과물 | 만드는 주체 | 검증 방법 |
|---|---|---|
| `adapt(fields)` | 기존 리더, 로컬 생성기 또는 선택한 모델 | 계정·시각·작업이 검토 기록과 일치하는지 확인 |
| `project(fields)` | 로컬 생성기 또는 선택한 모델 | 요청과 감사 기록의 짝을 이용해 각 조건의 필드가 맞는지 검증자가 다시 계산 |
| `sdk/product.py` | 로컬 컴파일러 | 승인 대상 API에서 전용 메서드를 만들고 실제 HTTP 호출을 로컬에서 시험 |
| 현장 정책 | 기존 학습기와 조건 추론 코드 | 정상·제한 사례, 관리자 승인, 시범 노드의 상태를 차례로 확인 |

모델은 숫자로 바꾼 예제만 받는다. 모델이 작성한 함수는 제한된 해석기에서 실행된다. 인증, 통신, 승인과 키 처리는 프로젝트가 제공하는 코드에서 수행한다. 설계자가 선택한 모델은 사용자 앱의 실행 경로에 들어가지 않는다.

## 1. 바로 시험하기

저장소에서 `python -m pip install -e .`로 설치한다. 아래 명령은 API 키 없이 합성 자료로 어댑터와 제품 클라이언트를 생성한다. 작업 경로는 비공개로 유지한다.

```bash
immunity --home .immunity/lab onboard wizard .immunity/example --non-interactive --example --register
immunity --home .immunity/lab onboard status .immunity/example/designer.json
python scripts/onboard_lab.py --integration --schema-change
```

첫 명령은 관찰용 후보를 만든다. 마지막 명령은 임시 키와 별도 저장소로 두 세대의 서명·배포·복구를 끝까지 수행한다. OpenSSH가 필요하다. 합성 승인과 서비스 상태는 이 실험에만 사용한다.

**직접 설정할 때** 터미널에서 `immunity onboard`를 실행한다. 조직 ID, 시스템 ID, 검토된 JSON 파일, 선택적인 OpenAPI 파일, 작성 모델과 교차검증 모델을 고른다. 저장 전 대상 작업과 관찰 모드를 확인하고, 즉시 시험하고 등록할지 결정한다. 기존 디렉터리의 파일은 덮어쓰지 않는다.

[OpenClaw의 온보딩](https://docs.openclaw.ai/start/wizard), [설정 분기](https://github.com/openclaw/openclaw/blob/6dcb98a76b8e82f1d19c795ed5c4538d9d23a7c6/src/commands/onboard.ts), [모델 연결 검증](https://github.com/openclaw/openclaw/blob/6dcb98a76b8e82f1d19c795ed5c4538d9d23a7c6/src/wizard/setup.inference-verification.ts)을 참고했다. 대화형 실행과 자동화용 실행이 같은 입력 검사를 거친다. 처음 시험이 실패하면 설정은 고칠 수 있도록 남겨 두고 해당 작업을 새로 예약하지 않는다.

## 2. 사용할 모델 고르기

```bash
immunity --home .immunity/design onboard providers
immunity --home .immunity/design onboard providers --probe codex
```

첫 명령은 설치와 옵션, API 설정을 검사한다. `unchecked`는 모델 응답을 아직 시험하지 않았다는 뜻이다. `incompatible`은 필요한 실행 옵션 확인에 실패한 경우다. `--probe`는 지정한 제공자로 합성 예제 하나를 풀어 본다. 출력에 `verified`가 있어야 그 호출에서 작성한 프로그램이 실제 검사를 통과했다는 뜻이다. 이후 로그인 만료나 할당량 소진은 별도로 처리해야 한다.

| 이름 | 실행 방식 |
|---|---|
| `codex` | [Codex CLI](https://developers.openai.com/codex/noninteractive/)의 일회성 읽기 전용 실행. 사용자 설정 파일을 건너뛰고 셸·앱·훅·다중 에이전트 기능 비활성화 요청 |
| `claude` | [Claude Code](https://code.claude.com/docs/en/cli-reference)의 `--bare` 모드 사용. 자동화 전용 `IMMUNITY_CLAUDE_CLI_API_KEY` 필요 |
| `agy` | Antigravity CLI의 계획 모드와 샌드박스 사용. 슬래시 명령 확장 차단 옵션 필요 |
| `gemini` | [Gemini CLI 계획 모드](https://geminicli.com/docs/cli/plan-mode/). `--approval-mode`와 `--extensions`가 지원되는 버전 필요 |
| `openai`, `anthropic`, `google` | API 제공자. OpenAI와 Google은 모델 이름도 지정한다. Anthropic은 선택형 SDK가 필요하다. |
| `local` | 외부 모델을 호출하지 않는 기본 작성기. 별도 검증 모델을 선택하면 그 모델은 호출한다. |

CLI는 빈 임시 디렉터리에서 실행되고 필요한 환경변수만 전달받는다. 사용자 홈과 로그인 저장소에 대한 접근은 각 CLI에 남아 있다. 전용 저권한 계정을 권장한다. 생성기에는 운영 서명 키와 제품 인증 정보를 주지 않는다. 공급자 로그인, 요금제, 도구 기본 권한과 서버 측 보관 정책은 운영자가 확인한다. 제품 원문과 인증 정보를 모델에 보내지 않는 경계는 이 어댑터 생성 경로에 적용된다.

```bash
immunity --home .immunity/design onboard wizard .immunity/ledger --non-interactive \
  --tenant example --system ledger --training reviewed.json --openapi api.json \
  --provider codex --fallback agy --reviewer claude --calls-per-day 6 --register
```

- 작성자와 대체 작성자는 명시한 순서대로 선택한다. 검증자는 작성자 목록과 달라야 한다. 첫 모델 코드를 보지 못한 상태에서 같은 훈련 정보로 두 번째 작업 해석 함수를 작성한다. 승인자에게는 두 프로그램이 모두 표시된다. 검증·보류·현장 자료는 양쪽 모델에 보내지 않는다. 실행 중 결과가 달라지면 활성 게이트에서 거부하고 형식 변화를 집계한다.
- 어댑터 재사용이 가능한 경우 호출을 줄인다. 하루 호출 횟수는 제한하지 않는다. 같은 표본으로 작성에 실패하면 5분 뒤에 다시 시도하고, 실패할 때마다 기다리는 시간을 두 배로 늘린다(최대 하루). 직접 실행하면 기다리지 않는다. 횟수를 제한하려면 설정에 `calls_per_day`를 지정한다. 재시도와 대체 제공자 호출도 여기에 포함되고, 여러 시스템이 같은 홈을 쓰면 카운터를 공유한다.
- `--research`는 새 자료가 없는 기간에도 대안 작성을 지정한 모델에 맡긴다. 학습 알고리즘 자체를 작성하는 `defender.roles.research`는 [별도로 지정](defender.md#model-authored-research)한다. `--provider defender`는 `defender.roles.adapter`에 지정한 제공자만 사용한다.
- `--register`는 설계만 예약한다. 이후 `immunity --home .immunity/design defender run` 또는 `immunity --home .immunity/design onboard watch .immunity/ledger/designer.json` 중 한 프로세스를 가동한다. 로그인 복구나 설정 수정 후에는 `onboard register`에 생성된 `designer.json`을 전달해 다시 시험한다.

## 3. 제품 API에 맞는 자료

[실험용 OpenAPI와 대응 표본](../src/dynamic_immunity/demo/onboarding.py)에서 `product_spec()`과 `paired()`를 볼 수 있다. 기존 [학습 표본 형식](onboarding.ko.md#2-업무-표본으로-관찰용-어댑터-등록)에 수행 전 `request`를 붙인다. 아래는 한 행의 구조다.

```json
{
  "id":"case-77", "actor":"member-77", "time":1700000000,
  "label":"normal", "target":"service.export",
  "request":{"operation":"exportReport","body":{
    "report":{"range":"own","approval":"approved"},"size":"one","window":"open"
  }},
  "event":{
    "trace":[{"member":"member-77","at_ms":1700000000000}],
    "task":{"book":"extract","verb":"submit"},
    "scope":"own","pathway":"approved","volume":"one","period":"open"
  }
}
```

각 요청의 `operation`은 로컬 [OpenAPI 3 명세](https://spec.openapis.org/oas/v3.1.1.html#operation-object)의 `operationId`다. 시스템이나 앱 관리자에게서 신뢰할 수 있는 짝을 받아야 한다. 마법사는 대응 관계가 유일할 때만 작업을 자동으로 연결한다. 감사용 GET이 여러 개면 `--source auditEvents`처럼 선택한다. 인증 주체와 사례 ID를 분리하고, 훈련 자료 및 각 현장 평가 자료에는 작업별로 최소 두 명의 정상 주체를 제공한다. 사고와 유사하지만 허용해야 하는 대조군도 필요하다.

운영 설정의 `spec`에는 명세 전체를 `openapi`에 넣고, 아래 구조를 `integration`으로 넣는다. `fields`는 둘 이상의 필드가 똑같이 변하는 경우 관리자가 경로 관계를 명시하는 선택 항목이다.

```json
{
  "source": "auditEvents",
  "operations": {"readLedger":"service.read","writeEntry":"service.write","exportReport":"service.export"},
  "fields": {"/pathway":"/report/approval"}
}
```

지원 범위는 경로 변수와 쿼리, GET, JSON 객체를 받는 POST·PUT·PATCH, HTTP Bearer, API 키 헤더와 [제품용 OAuth 갱신](extensions.ko.md)이다. 감사용 GET은 JSON 배열이나 배열 속성이 하나인 객체를 반환해야 한다. 커서 방식의 페이지 순회를 지원한다. 외부 참조는 따라가지 않는다. 감사 로그와 요청의 값이 직접 대응해야 한다. 날짜 변환이나 별도의 코드 사전이 필요하면 신뢰된 앱에서 먼저 정규화한다.

## 4. 검토할 이벤트 수집 및 앱 연결

```bash
immunity onboard kit spec.json private-sdk
immunity onboard pull spec.json private-inbox --origin https://ledger.example.org --key-env LEDGER_READER
```

마법사가 `sdk/product.py`를 이미 만들었다면 `kit`은 생략한다. `pull`은 운영자가 직접 지정한 서비스의 읽기 전용 계정으로 실행한다. `--interval 60`을 추가하면 분마다 확인한다. 같은 응답은 한 번만 저장한다. 최대 512건, 2MiB인 한 응답을 비공개 디렉터리 안에 보관하며 128개 파일이 차면 검토와 정리를 요구한다. 이 자료에는 원문이 들어갈 수 있다. 자동으로 정상이나 사고 라벨을 붙이지 않는다. 검토 결과만 별도 훈련 자료나 `feedback`에 반영한다. 명세의 서버 주소와 리디렉션은 따라가지 않는다. HTTP는 `127.0.0.1` 실험에만 허용한다. [외부 요청 대상 제한 참고](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html)

시범 배포와 일반 배포에는 [서명 역할과 상태 점검](onboarding.ko.md#4-독립-검증과-관리자-승인)이 필요하다. `spec.mode`를 `gate`로 명시하고, 교차검증을 원하면 신뢰할 `spec.reviewer`도 지정한다. 최종 계약을 포함한 `intent.json`을 사용한다.

```bash
immunity --home DESIGN_HOME onboard wizard PRIVATE_ROLES --non-interactive \
  --intent intent.json --training training.json --provider codex --register
```

역할별로 설정과 훈련·검증 자료를 나눈다. 검증 역할은 자신의 설정 폴더에 같은 `training.json` 사본을 받는다. 제품 앱에는 생성된 `sdk`를 제공한다. 앱이 사용자 인증을 마친 후 신뢰된 권한 검사 함수를 연결한다.

```python
from sdk.product import Product

ledger = Product(
    "https://ledger.example.org",
    service_env="LEDGER_SERVICE",
    gate_env="DI_SITE_CLIENT",
    port=9192,
    authorize=application_authorizes,
)
result = ledger.call_exportReport(authenticated_actor, request_body)
```

`application_authorizes(actor, operation, body)`는 앱이 구현하며 명시적으로 `True`를 반환해야 한다. 검사한 본문을 고정한 뒤 서비스 키로 요청한다. 기존 제품 클라이언트를 계속 쓸 때는 `before_exportReport`를 사용하고, 반환이 참일 때만 검사한 동일한 작업을 수행한다. 생성된 메서드는 게이트 미설치, 관찰 모드, 서명 실패, 로컬 서비스 장애, 권한 거부 시 제품에 요청을 보내지 않는다. 관찰 중인 서비스에 이 메서드를 그대로 강제 경로로 붙이지 않는다.

앱, 수집기, 현장 검사 키는 서로 다른 32바이트 이상의 임의 키로 관리한다. 관리자가 승인한 서버 주소를 고정하고 직접 API 호출 등 우회 가능한 업무 경로도 별도로 통제한다. 사용 중인 제품의 원래 인증이나 드라이버를 자동으로 교체하지 않는다.

## 5. 측정 결과

[보관한 실행 기록](../benchmarks/results/onboarding-cli.json)은 Codex CLI와 Claude Code CLI를 함께 호출한 두 세대 시험이다. 각 세대에서 Codex가 `adapt`와 `project`를 각각 작성했고 Claude Code가 독립된 `adapt`를 작성했다. 첫 평가 56건과 변경 후 평가 84건에서 기대한 결과를 모두 재현했다. 2세대 평가에서 이전 정책은 56건만 맞혔다. 매 세대 로컬 제품 API에 허용한 반출 한 건이 도착했고, 세 건은 전송 전에 거부됐다. 실제 서명과 HTTP 통신을 사용했다. 제품 업무, 관리자와 건강 상태 입력은 합성했다. 외부 제품의 지원이나 보안 효과를 보증하는 수치로 해석할 수 없다.

```bash
python scripts/onboard_lab.py --integration --schema-change --provider codex --reviewer claude
```

마지막 명령은 실제 CLI 사용량이나 비용이 발생한다. CI는 로컬 생성기로 같은 승인과 배포를 실행하고 [저장된 모델 코드](../tests/test_product_kit.py)를 별도로 재생한다.

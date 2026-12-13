# 새 시스템을 등록해 방어 어댑터를 학습시키기

모델을 사용할 때는 먼저 같은 홈에서 [AI 게이트웨이](ai-gateway.ko.md)를 설정한다. `--provider defender`는 `adapter` 역할을 사용한다. 별도 작성자를 `adapter_review`에 배정한 뒤 `--reviewer 프로필명`으로 독립 검토를 선택한다. 기존 제공자별 인증 방법과 `defender.roles` 예제는 관리 프로필이 없는 홈에 적용된다.

`immunity onboard`의 첫 화면에서 제품 어댑터 설계, [새 수집기와 기존 파이프라인](telemetry.ko.md), [관리 명부](managed-assets.ko.md), [백업](recovery.ko.md), 감사 기록 폴더 중 시작 경로를 고른다. 아래의 단일 시스템 설계는 1번 또는 `immunity onboard wizard`로 실행한다.

[운영체제 감사 기록](host-audit.ko.md)은 7번, [PostgreSQL·MySQL 자동 등록](databases.ko.md)은 8번, [직접 접속용 DB 뷰](database-views.ko.md)는 9번, [Linux QEMU 가상 머신](virtualization.ko.md)은 10번, [Apache Guacamole 원격 데스크톱](guacamole.ko.md)은 11번, [Envoy를 통한 여러 서비스 연결](mesh.ko.md)은 12번을 선택한다.

서버가 먼저 응답하거나 접속 중에도 권한을 확인해야 하는 업무는 13번 [장기 TCP 연결과 자동 등록](stream-access.ko.md)을 선택한다. Windows에서 명명된 파이프를 사용하는 경우 [Windows 설치 절차](windows-stream.ko.md)를 따른다.

전용 커넥터가 없으면 [제품 연결 스킬](connecting-products.ko.md)을 해당 프로젝트에 설치한다. 14번은 독립적인 명부를 준비해 누락과 작업별 검사 상태를 대조한다.

여러 자산이나 감사 로그 폴더를 연결하려면 [자산 목록 자동 연결](inventory.ko.md)부터 시작한다.

업무 시스템이 기록하는 사건 형식과 실행 전 권한 검사 지점이 서로 다를 수 있다. `immunity onboard`는 등록된 자료를 읽어 기존 어댑터를 확인하고, 맞지 않으면 새 변환 함수를 만든다. 이 함수는 제품이 보낸 작업을 내부 작업 번호로 바꾼다. 계정과 시각은 별도의 코드가 검증하고, 차단 여부는 검증을 통과한 정책이 결정한다.

[영문 요약](onboarding.md) · [등록 스킬](../.agents/skills/immunity-onboard/SKILL.md) · [실험 코드](../scripts/onboard_lab.py) · [원본 사례](../src/dynamic_immunity/demo/onboarding.py) · [정책 실행 구조](enterprise.ko.md)

<p align="center">
  <a href="assets/onboarding.ko.svg"><img src="assets/onboarding.ko.svg" alt="등록한 시스템에서 위로 올라가면 어댑터 생성과 업무 학습, 오른쪽으로 돌아가면 Arena 검증과 승인, 왼쪽으로 돌아오면 시범 배포와 현장 검사다." width="100%"></a>
</p>

가운데 등록한 시스템에서 출발한다. 위쪽 화살표를 따라가면 표본이 검증과 승인을 거쳐 현장 정책이 되는 과정을 볼 수 있다. 왼쪽은 실제 작업을 실행하기 직전에 거치는 경로다. [Archify 원본](diagrams/onboarding.ko.json)

## 먼저 로컬에서 실행하기

처음 연결할 때는 `immunity onboard`로 대화형 설정을 시작할 수 있다. [모델 선택과 전용 API 클라이언트 생성](connectors.ko.md)에서 CLI별 인증, 교차검증, 원본 이벤트 수집과 제품 측 검사 함수 연결을 다룬다.

저장소 루트에서 `python -m pip install -e .`로 설치한 뒤 다음 명령을 실행한다. Python 3.10 이상과 Ed25519 서명을 지원하는 OpenSSH가 필요하다.

```bash
python scripts/onboard_lab.py --schema-change
```

실험은 임시 디렉터리에서 5개 서명 키, 6개 역할별 저장소와 로컬 HTTP 검사 서비스를 만든다. 조회·작성·반출을 구분하는 어댑터를 만들고, 일반 반출과 제한할 반출을 구분해 검사한다. 두 번째 세대에는 제품이 일괄 반출을 추가한다. 시범 관찰과 첫 일반 노드 관찰에 실제 시간을 써서 총 93초 이상 걸린다. 마지막에 서비스 이상을 넣어 이전 버전의 판정까지 복원되는지 확인한다. 승인·상태 입력은 이 임시 실험 안에서만 합성한다. 기본값은 로컬 생성기다.

실제 OpenAI 모델이 변환 프로그램을 작성하는 실험은 `OPENAI_API_KEY`를 설계 프로세스에만 주입한 뒤 명시적으로 실행한다. 호출 비용이 발생한다. 이 실험은 새 임시 홈을 만들 때마다 자체 호출 예산을 갖는다.

```bash
python scripts/onboard_lab.py --schema-change --provider openai --model gpt-5.4-mini
```

### 측정한 개선

| 독립된 계정·사례 ID로 다시 시험한 조건 | 이전 버전 | 새 버전 |
|---|---:|---:|
| [작업 형식 유지, 제한 사례만 추가](../benchmarks/results/onboarding.json) | 56 / 68 | 68 / 68 |
| [일괄 반출 작업 코드도 추가](../benchmarks/results/onboarding-upgrade.json) | 56 / 84 | 84 / 84 |

첫 실험에서는 한 번 작성한 어댑터를 그대로 사용했고, 두 번째 실험에서는 세대마다 모델이 코드를 새로 작성했다. 두 번째 실험의 이전 버전은 새로운 작업 16건을 해석하지 못했고, 이미 인식하는 작업에서 제한 대상 12건을 놓쳤다. 새 버전은 정상 56건, 제한 28건을 분류했다. 어댑터 오류는 차단 성공으로 세지 않는다. 일반 HTTP 검사에서도 새 코드의 정상 반출은 통과시키고 제한 반출은 거부했다.

두 결과는 정해진 회계 업무 조합을 재생한 **합성 실험**이다. 계정과 사례 ID는 나눴지만 같은 업무 생성기를 사용했다. 임의의 제품에 대한 실전 차단율이나 오탐률로 일반화할 수 없다. 초기 개발 중에는 모델이 우연히 같이 변하는 필드를 잘못 선택해 학습 검사에서 탈락하기도 했다. 기록 파일의 모델 호출 수는 각각의 성공한 재현 실험에 한정된다. [회귀 테스트](../tests/test_onboarding.py)는 저장된 실제 프로그램과 새로 생성한 표본만으로 두 비교를 재현한다.

## 1. 제품 형식과 권한 범위 확인

`records.json`은 제품이 내보낸 원본 JSON 객체의 배열이다. 선택 인자로 로컬 [OpenAPI 3 명세](https://spec.openapis.org/oas/v3.1.1.html#operation-object) JSON도 넣을 수 있다.

```bash
immunity onboard discover records.json --openapi openapi.json
```

내장 어댑터의 구분 필드, 시각, 주체가 맞는지 확인하고 HTTP 메서드와 작업 이름에서 가능한 기능을 요약한다. 서버 주소나 외부 참조를 따라가지 않는다. 형식 판정은 힌트다. 장비를 원격으로 탐색하거나, 플러그인을 설치하거나, 권한을 획득하지 않는다. 예를 들어 API에 내보내기 기능이 있어도 이를 실행 전에 거부하려면 제품의 신뢰된 훅에 검사를 연결해야 한다.

## 2. 업무 표본으로 관찰용 어댑터 등록

관리자가 통제하는 비공개 디렉터리에 `designer.json`을 만든다. 대상 목록을 생략하면 관찰용으로만 표본의 작업 목록을 추론한다. 경로는 이 파일을 기준으로 해석한다.

```json
{
  "spec": {"tenant": "example", "system": "ledger"},
  "training": "training.json"
}
```

`training.json`은 다음 형식의 객체를 담은 배열이다. 한 행은 데이터 모양을 보여주는 예시이며, 이것만으로 학습에 충분하지 않다.

```json
[
  {
    "id": "case-001", "actor": "member-001", "time": 1700000000,
    "target": "service.export", "label": "normal",
    "event": {
      "trace": [{"member": "member-001", "at_ms": 1700000000000}],
      "task": {"book": "extract", "verb": "submit"},
      "scope": "own", "pathway": "approved", "volume": "one", "period": "open"
    }
  }
]
```

- 바깥쪽 `actor`와 `target`은 인증한 주체와 실제 수행하는 작업이며 앱이나 검토자가 보증한다. `time`은 UTC 초다. `event`는 원본 제품 레코드다. 인증되지 않은 요청 본문이 자기 정답을 정하게 해서는 안 된다.
- `normal`은 검토가 끝난 정상 업무, `incident`는 검토가 끝난 제한 사례다. 각 작업·결과 조합에서 최신 주체 한 명을 통째로 떼어 두고 훈련에는 서로 다른 두 주체 이상이 남아야 한다. 작업별 정상 사례는 반드시 있어야 한다. 정상 사례만 있어도 기준선을 만들 수 있다. 낯선 패턴만으로 차단 규칙이 생기지 않는다.
- 오류를 숨기지 않으려면 같은 정상 작업을 서로 다른 부서, 시각, 처리 방식으로 반복한 사례를 넣는다. 조건 하나를 빼면 정상인 대조군도 필요하다. 사례 번호를 재사용하지 않는다.
- 신뢰할 수 있는 시각과 주체 필드가 여러 개면 `spec.actor`, `spec.time`에 `/trace/0/member`처럼 경로를 지정한다. 학습 가능한 범위는 `spec.fields`의 명시적 경로 목록으로 좁힐 수 있다. 경로는 [JSON Pointer](https://datatracker.ietf.org/doc/html/rfc6901)의 단순 부분집합이다. 이름, 점, 밑줄, 하이픈과 배열 인덱스를 지원한다. 이스케이프, 와일드카드, 임의 표현식은 지원하지 않는다.
- 이 버전은 한 시스템에 한 영역, 최대 16개 작업, 512개 표본, 12개 범주형 필드와 필드당 최대 8개 값을 지원한다. 업무 라벨, 본문, 토큰, 명령줄 등은 예측 필드에서 제외한다. 현장에서는 안전한 범주만 추린다. 작은 집합의 해시와 필드 경로로 원래 의미를 추정할 수 있으므로 정책 파일도 비공개로 관리한다.

예시를 재현하려면 프로젝트 설치 후 빈 실험 디렉터리에서 다음을 실행한다. 파일이 이미 있는 작업 공간에 덮어쓰지 않는다.

```bash
python - <<'PY'
from pathlib import Path
import json
from dynamic_immunity.demo.onboarding import panel
rows = panel("example")
Path("training.json").write_text(json.dumps(rows), encoding="utf-8")
Path("records.json").write_text(json.dumps([r["event"] for r in rows]), encoding="utf-8")
PY
immunity onboard discover records.json
immunity --home .immunity/design onboard register designer.json
immunity --home .immunity/design onboard status designer.json
immunity --home .immunity/design onboard list
```

`register`는 등록 즉시 형식 판별, 학습, 보류 표본 재생까지 수행하고 설계 작업을 저장한다. `candidate`는 배포 전 상태다. 프로그램만 등록됐다고 외부 서비스에 변경이 생기지 않는다. 등록한 작업은 `immunity --home .immunity/design defender run`에서 주기적으로 처리된다. 기존 Defender의 다른 모델 연결 설정도 적용되므로 설계 역할만 실행하려면 아래의 `onboard watch`를 사용한다.

## 3. 기존 어댑터 선택과 AI 생성

기존 [제품 어댑터](../src/dynamic_immunity/control/adapters.py)가 훈련 표본 전체에서 시각, 계정, 작업 구분을 정확히 재현하면 이를 재사용한다. 카탈로그에 맞는 변환이 없으면 새 `adapt(fields)` 함수를 만든다. 기본 로컬 생성기는 작업을 결정하는 최소 필드 조합을 찾는다. 설계 설정의 최상위에 `"provider": "openai", "model": "gpt-5.4-mini", "calls_per_day": 2`를 추가하면 OpenAI API가 직접 코드를 작성한다. `anthropic`은 선택형 SDK와 해당 API 인증이 필요하다.

모델 입력은 필드 번호, 범주 번호, 작업 정답 번호와 빈도 관계이다. 예시 원문, 계정명, API 문서, 작업명, 사고 라벨은 넣지 않는다. 재시도 시 직전 변환식과 틀린 훈련 행 번호를 전달할 수 있다. 코드가 다룰 수 있는 자료는 숫자 벡터로 제한한다. [해석기](../src/dynamic_immunity/immune/program.py)는 호출마다 최대 2,048단계 안에서 단일 작업 번호만 반환하게 한다. 코드에는 파일, 셸, 네트워크, 동적 import나 배포 권한이 없다. 거부된 코드와 모델 오류를 성공으로 기록하지 않는다.

[현장 정책 학습기](../src/dynamic_immunity/onboarding/learning.py)는 작업별 정상 조합의 빈도와 제한 사례의 구분 조건을 학습한다. 신규 차단 조건에는 2∼6개 항목, 독립된 지지 주체 2명 이상, 각 항목에 대한 정상 대조군이 필요하다. 기존 모델 작성 학습기와 로컬 조건 추론을 함께 쓴다. 어댑터의 디코딩 결과와 실제 판정은 [Arena](../src/dynamic_immunity/control/arena.py)의 동일한 재생기로 평가한다. 본래 제품의 권한은 확장하지 않는다.

## 4. 독립 검증과 관리자 승인

관찰 결과로 연동할 범위를 정하고, 아래 구조의 `intent.json`을 작성한다. `keys` 안의 값은 모두 자리표시자다. 실제 공개키는 `ssh-ed25519`와 Base64 값 두 부분만 넣고 뒤의 설명은 뺀다. [지원 작업 목록](../src/dynamic_immunity/control/model.py)에서 하나의 영역을 선택한다. 백업 삭제·보존 기간 변경·복구 권한은 어댑터에 위임할 수 없다.

```json
{
  "spec": {
    "tenant": "example", "system": "ledger", "mode": "gate",
    "targets": ["service.read", "service.write", "service.export"]
  },
  "trust": {
    "tenant": "example", "canary": "pilot", "soak_seconds": 60,
    "keys": {
      "validation": "<검증자 공개키>", "approval": "<관리자 공개키>",
      "publication": "<발행자 공개키>", "witness": "<시범 노드 공개키>",
      "recovery": "<별도 복구 담당자 공개키>"
    }
  },
  "node": "office"
}
```

```bash
immunity onboard prepare intent.json roles
```

이 명령은 새 디렉터리에 6개 설정 파일만 만든다. 파일마다 `spec`은 동일하게 유지한다. `immunity onboard inspect spec.json training.json`으로 대상과 필드를 먼저 검사할 수 있다. `spec.json`에는 위의 `spec` 객체만 넣는다. 같은 이름으로 이미 배포한 시스템의 모드·권한·필드 계약을 바꾸려면 새 시스템 ID와 별도 검증 절차를 사용한다.

| 역할 | 운영자가 제공할 입력 | 하는 일 |
|---|---|---|
| `designer` | `training.json`, 선택한 생성기와 검토 완료 피드백 | 후보 생성, 보류 표본 평가, 정기 실험 |
| `validator` | 같은 훈련 자료와 피드백, 비공개 `review.json`, `validation.key` | 변환·기준선 재계산, 현행 버전과 독립 비교 후 서명 |
| `approver` | [승인 채널 설정](channels.md), 검토 담당자 | 변경 내용 공개, 승인 요청, 명시적 서명 시에만 관리자 키 사용 |
| `publisher` | `publication.key` | 서명을 재검증하고 시범용과 일반용 배포본을 차례로 발행 |
| `pilot` | `pilot-cases.json`, `pilot-health.json`, `witness.key` | 시범 적용, 정상 동작 검증과 증명 서명 |
| `site` | `site-cases.json`, `site-health.json` | 해당 현장의 검사를 수행하고 이전 정상 버전을 보관 |

운영에서는 계정과 `--home`, 개인키를 나눈다. 템플릿 중 각 역할에 필요한 파일만 해당 계정으로 배포한다. 공유하는 `exchange`는 시스템별 하위 경로에 후보, 검증본, 승인본, 시범본, 증명, 일반 배포본을 전달한다. 파일을 만드는 쪽은 소유자 전용으로 쓴다. 서로 다른 계정이나 서버를 연결하려면 운영자가 파일별 작성 권한과 원자적 복사 경로를 마련해야 한다. 개인키, 키 환경변수, 원본 패널과 서비스 상태는 교환 경로에 두지 않는다. `recovery` 공개키는 기존 신뢰 구성과 공유하며 등록 과정에서 복구 개인키는 사용하지 않는다.

검증·시범·일반 역할에 같은 `DI_PANEL_KEY`를 제공한다. 이는 사례 ID와 주체의 중복을 가명으로 확인하는 32바이트 이상의 임의 키다. 훈련과 독립 검증에 같은 주체나 ID가 있으면 서명이 거절된다. 시범·일반 노드도 훈련과 검증에 사용한 사례를 거부한다. 각 현장의 사례도 서로 분리해서 관리한다. 각 작업에는 정상 주체 두 명 이상, 각 제한 조건에는 독립적인 일치 주체 두 명 이상과 조건 하나씩만 다른 정상 사례들이 필요하다. 모든 검증 파일은 `training.json`과 같은 배열 형식이다. 파일 크기 상한은 2MiB이며 서명 본문은 128KiB 이내로 제한된다.

각 명령은 해당 역할의 환경에서 실행한다. `watch`는 기본 5초마다 확인하며 `step`은 한 번만 실행한다. 첫 줄은 등록과 최초 실험을 수행한다. 그 뒤 설계는 Defender 또는 설계 전용 `watch` 중 하나에서 실행한다.

```bash
immunity --home DESIGN_HOME onboard register roles/designer.json
immunity --home DESIGN_HOME onboard watch roles/designer.json
immunity --home VALIDATION_HOME onboard watch roles/validator.json
immunity --home REVIEW_HOME onboard watch roles/approver.json
immunity --home PUBLISH_HOME onboard watch roles/publisher.json
immunity --home PILOT_HOME onboard watch roles/pilot.json --port 9191
immunity --home SITE_HOME onboard watch roles/site.json --port 9192
```

관리자는 `review`에서 프로그램 원문, 작업 목록, 조건별 필드 경로와 값 해시, 독립 비교 결과, 검증본 해시와 티켓을 확인한다. 허용된 대화 채널이나 관리 화면에서 결정했다면 CLI 승인 줄을 건너뛴다. 마지막 명령은 해당 결정을 **동일한 검증본에만** 서명한다. 대화 채널에서의 승인만으로는 배포가 시작되지 않는다.

```bash
immunity --home REVIEW_HOME onboard review roles/approver.json
immunity --home REVIEW_HOME approvals approve TICKET --by REVIEWER
immunity --home REVIEW_HOME onboard sign roles/approver.json TICKET /private/approval.key
```

결정이 없으면 티켓은 기본 30분 후 만료된다. 응답 없이 만료된 요청에 한해 `onboard renew roles/approver.json`으로 새 티켓을 만든다. 거부된 티켓을 재사용할 수 없다. 검증 서명의 배포 기한 24시간이 지났다면 검증자 홈에서 `onboard renew roles/validator.json`으로 아직 발행되지 않은 후보를 다시 시험한다. 새 검증본은 새 결정과 서명을 요구한다. 기한 만료가 이미 설치한 정책을 해제하지는 않는다.

## 5. 단계적 활성화와 장애 대응

설치 시 노드는 계약과 서명, 부모 버전, 현장 검증 자료를 확인한다. 여러 버전을 운영할 때 `site-cases.json`과 `pilot-cases.json`은 `{"1": [...], "2": [...]}` 형태로 버전별 배열을 미리 준비한다. 버전을 하나만 다룰 때에는 배열 하나도 허용한다. 새 버전 자료를 준비하면서 현재 버전의 검사를 지우지 않는다.

서비스를 직접 확인하는 독립적인 상태 측정기가 다음 형식의 JSON 파일을 원자적으로 교체해야 한다. `at`에는 실제 측정한 UTC 초, `revision`에는 관찰한 설치 버전이 들어간다. 아래 오래된 시각은 예시다. 시범 노드의 `node` 값은 `pilot`이다. 응답 성공, 권한 검사 결과, 주요 업무 성공 여부 등 현장에 맞는 검사를 구성한다.

```json
{"system":"ledger","node":"office","revision":1,"at":1700000000,"ok":true}
```

- 5∼10초 간격으로 갱신한다. 첫 상태를 기다리는 유예시간은 30초다. 시범 노드의 서로 다른 측정 시각이 두 번 이상이고 그 차이가 `soak_seconds` 이상이어야 한다. 기본 60초, 최소 30초다. 같은 시각의 파일을 반복해서 읽어도 통과할 수 없다.
- 일반 배포에는 최근 5분 안에 끝난 시범 증명이 필요하다. 일반 노드도 자체 사례를 재생하고 상태를 감시한다. `ok: false`, 상태 만료, 현장 재생 실패가 발생하면 해당 노드가 어댑터와 정책을 한꺼번에 이전 정상 버전으로 돌린다. 첫 설치였다면 제품 자체 권한 검사만 남는다. 철회한 버전을 다시 설치할 수 없다. 시범 노드는 아직 소비되지 않은 증명을 로컬 교환 경로에서 지운다. 다른 서버에 이미 복제된 파일이나 실행한 작업까지 회수하지 않는다.
- `immunity --home SITE_HOME onboard status roles/site.json`에서 `active`, `healthy`, `withdrawn`, `high`, `history`와 형식 변경 집계를 확인한다. `high`는 철회한 버전까지 포함한다. 다음 배포는 더 높은 번호와 서명된 계보를 요구한다. 장기 오프라인 노드에는 누락된 중간 배포본을 순서대로 전달할 수 있도록 별도 보관한다.

**실제 검사 지점**은 제품 소유자가 연결한다. 각 앱과 그 노드에만 32바이트 이상의 별도 임의 키를 배포한다. 일반 노드는 `DI_SITE_CLIENT`, 시범 노드는 `DI_PILOT_CLIENT`를 사용한다. 애플리케이션이 사용자를 인증하고 원래 권한을 확인한 후, 작업을 실행하기 직전에 다음 호출을 추가한다.

```python
from dynamic_immunity.control.client import permits_record

guard = {"port": 9192, "tenant": "example", "system": "ledger", "key_env": "DI_SITE_CLIENT"}
if not permits_record(guard, raw_event, actor=authenticated_identity, target="service.export"):
    raise PermissionError("Local policy check refused this operation")
```

`raw_event`는 앱이 신뢰하는 현재 작업의 입력이다. 표본의 `event`와 같은 구조로 만들고 현재 시각 오차는 5초 이내로 맞춘다. 서명한 로컬 HTTP 입력은 Base64 변환 후 8,192자 이내다. SDK는 서버 장애나 서명 실패 시 `False`를 반환한다. 초기 관찰 단계에서는 이 값을 기록하고 업무 중단 조건으로 사용하지 않는다. 활성 `gate`에서는 주체·작업·시각 불일치나 규칙 판정에 필요한 값 누락을 거부한다. 처음 보는 정상 조합은 검토 대상으로 집계한다.

신뢰된 로컬 프로세스라면 `onboard check roles/site.json`에 `actor`, `target`, `event`가 있는 JSON을 표준 입력으로 넣을 수 있다. 종료 코드는 통과 0, 거부 1, 입력이나 설정 오류 2다. `onboard collect roles/site.json destination.json`은 활성 `gate`의 제한 조건과 일치할 때만 [기존 중앙 수집기](enterprise.ko.md)에 전달할 인증된 신호를 출력한다. 해당 출처 이름은 시스템 ID, 형식은 `json`이어야 한다. 예를 들어 같은 영역의 `service.export`를 `service.bulk`에 매핑한다. 별도 발신 키와 가명 처리 키가 필요하다. 원본 레코드는 보내지 않는다.

## 6. 새 업무가 생겼을 때와 조용한 기간

설계·검증 설정 양쪽에 `"feedback": "reviewed.jsonl"`을 추가하면 관리자가 검토를 마친 업무 사례를 한 줄에 한 건씩 보탤 수 있다. 새 파일을 먼저 만들고 각 행을 줄바꿈으로 끝낸다. 마지막 행이 덜 쓰였으면 다음 실행까지 기다린다. 등록 설정이나 권한 범위가 달라지면 Defender가 멈춰서 검토를 요청하므로 다시 등록한다. 신규 증거로 어댑터를 재사용하거나 다시 작성한다. 후보는 기존 제한 조건과 정상 패턴을 유지해야 한다. 독립 평가에서 정확히 판정한 수가 늘거나, 같은 정확도에서 미인식 정상 사례가 줄어야 배포 검토에 올라간다.

새로운 공격이 없어도 기본 6시간마다 `exercise_seconds` 주기로 프로그램을 다시 비교한다. 같은 업무 표본에서 반복 조건을 묶어 단순화하고, `research: true`를 설정하면 선택한 모델에 새 프로그램 작성을 맡길 수 있다. 성능만 달라진 경우에는 다음 조건을 모두 요구한다.

1. 기존 버전의 일반 배포가 끝났고, 정책·정상 기준선과 입력 형식이 동일하다.
2. 미등록 값을 포함한 입력 벡터 **전체**가 4,096개 이내이며 모든 출력이 같다. 더 큰 공간은 이 경로로 승인하지 않는다.
3. 훈련 자료와 독립 평가 양쪽에서 해석기 실행 단계가 감소한다. 동일한 서명·관리자 승인·시범 배포 절차를 다시 거친다.

[조용한 기간 회귀 시험](../tests/test_onboarding.py)에서는 6개 필드의 729개 입력에 대해 동등성을 확인했다. 합성 표본 56건을 처리하는 단계는 1,152회에서 1,056회로 줄었다. 이는 코드 해석기가 센 명령 수다. 요청 지연시간은 별도로 측정해야 한다.

모델 호출 상한은 설계 홈별 UTC 일자 기준 기본 2회, 최대 16회다. 금액 한도는 제공자 쪽에서 관리한다. `onboard status`로 최근 정기 실험, 호출 예산과 적용 상태를 조회한다. `immunity --home DESIGN_HOME onboard remove REGISTRATION_ID`는 Defender의 예약 설계 작업만 해제한다. 별도로 실행한 `watch`, 배포된 방어, 원본과 감사 기록은 그대로 남는다.

**운영 범위**에는 등록한 JSON과 [지원하는 OpenAPI 작업](connectors.ko.md)의 클라이언트·인증 헤더·수집기·검사 함수 생성이 포함된다. 제품별 추가 인증 플러그인, 커널 드라이버, 로그 수집 권한, 독립 상태 측정기, 계정별 파일 동기화는 운영 환경에서 제공해야 한다. 훈련 자료와 평가 자료가 같은 원인으로 오염되면 이 절차로 실제 안전성을 보증할 수 없다. [로그에서 제외할 데이터](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html#data-to-exclude)와 [모델의 도구 권한 제한](https://cheatsheetseries.owasp.org/cheatsheets/LLM_Prompt_Injection_Prevention_Cheat_Sheet.html)도 함께 검토한다.

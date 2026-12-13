# 전용 커넥터가 없는 제품 연결과 검증

[English](connecting-products.md) · [연결 스킬](../.agents/skills/immunity-connect/SKILL.md) · [관측기](inventory.ko.md) · [승인 배포](onboarding.ko.md) · [검증 현황](coverage.ko.md)

제품 코드를 다루는 AI 에이전트가 **제품의 감사 형식을 읽고, 전용 연결 설정을 만들고, 새 이벤트의 수신을 검증**한다. 제품마다 전용 플러그인을 배포할 필요가 없다. 제품이 제공하는 내보내기, 감사 API, SDK 또는 실행 전 훅 중 적어도 한 가지는 접근할 수 있어야 한다.

## 제품 프로젝트에 스킬 설치

이 저장소에서 설치한 `immunity` 명령으로 연동하려는 제품의 기존 프로젝트 폴더를 지정한다. 에이전트에 맞는 한 줄을 선택한다.

```bash
immunity onboard skill /path/to/application --agent codex
immunity onboard skill /path/to/application --agent claude
immunity onboard skill /path/to/application --agent agy
```

[Codex](https://developers.openai.com/codex/skills/)와 [Antigravity](https://antigravity.google/docs/ide/skills)는 프로젝트의 `.agents/skills/immunity-connect`, [Claude Code](https://code.claude.com/docs/en/skills)는 `.claude/skills/immunity-connect`를 사용한다. 스킬은 배포 패키지에 들어 있다. 설치 과정에서 인터넷 요청, 전역 설정 변경, 기존 파일 덮어쓰기는 없다. 같은 내용이면 `unchanged`를 반환한다. 다른 도구에서는 [SKILL.md](../.agents/skills/immunity-connect/SKILL.md)와 그 아래 참조 문서를 함께 제공한다.

제품 프로젝트에서 새 세션을 시작해 다음과 같이 요청한다. 프로젝트에 필요한 데이터 접근 범위는 운영자가 정한다.

> $immunity-connect 로 이 사내 정산 제품을 Dynamic Immunity에 연결해 줘. 제공한 감사 API 명세와 가명 표본으로 어댑터를 만들고, 허용한 읽기 경로에서 새 이벤트를 확인해 줘. 별도 SDK가 필요하면 수집기와 테스트를 이 프로젝트에 작성해 줘. 운영 권한은 바꾸지 마.

Claude Code에서 직접 호출할 때는 `/immunity-connect`를 사용한다. 이 스킬을 실행하는 도구와 Dynamic Immunity의 백그라운드 모델 설정은 서로 독립적이다. CLI의 필드 검사와 명부 생성은 모델을 호출하지 않는다.

## 파일 연결을 직접 재현하기

아래는 비어 있는 로컬 폴더에서 재현하는 **합성 시험**이다. 실제 제품에서는 승인된 내보내기에서 새 행을 받아 제품 측 기록과 대조한다.

```bash
umask 077
mkdir -p .immunity
cd .immunity
printf '%s\n' '{"detail":{"opCode":"view"},"principal":{"ref":"u1"},"clock":{"utcMs":1700000000000}}' > sample.json
printf '%s\n' '{"detail":{"opCode":"review"},"principal":{"ref":"u2"},"clock":{"utcMs":1700000001000}}' > other.json
immunity onboard fields --sample sample.json
immunity onboard adapter office payroll payroll-v1 --sample sample.json \
  --event /detail/opCode --actor /principal/ref --time /clock/utcMs --milliseconds \
  --domain service --file audit.jsonl
immunity onboard adapter-test payroll-v1/inventory.json other.json
python -c 'import json,time; print(json.dumps({"detail":{"opCode":"view"},"principal":{"ref":"u3"},"clock":{"utcMs":int(time.time()*1000)}}))' >> payroll-v1/audit.jsonl
immunity --home observer onboard connect payroll-v1/inventory.json
immunity --home observer onboard connections --history
```

`fields`는 필드 경로와 자료형별 개수를 표시한다. 필드 **이름**에 민감 정보가 있으면 가명화한다. `adapter`는 새 폴더에 `inventory.json`만 만든다. 원문, 인증 값과 학습용 정답을 복사하지 않는다. `adapter-test`는 별도 표본을 읽는다. 세 명령은 `--sample` 또는 로컬 시험 파일을 사용할 때 제품과 통신하지 않는다.

`connect`의 `systems[].adapter`가 준비 단계의 해시와 일치하는지 확인한다. 첫 실행에서 `observing`, `records=1`과 `activity.new_records=1`을 기대한다. 다시 실행하면 추가 행이 없는 JSONL은 `idle` 상태가 된다. 값이 빠지거나 자료형이 달라지면 `schema_drift`, 읽기 실패는 `source_error`, 오래된 행은 `stale`이다. 입력을 고쳤으면 같은 경로에서 다시 확인한다. 매핑이 바뀌면 새 폴더에서 재시험한다.

### API, SDK 및 업무 제어

고정 GET을 쓰려면 위 `adapter` 명령의 `--file`을 다음 옵션으로 바꾼다. 표본도 같은 배열 구조를 사용한다.

```text
--url https://audit.example.org/v1/history --key-env DI_PRODUCT_READER
--envelope /data/items --openapi api.json --operation listHistory
```

명세를 주면 지정한 GET과 경로가 일치하는지 확인한다. 서버 주소는 운영자가 지정한다. 전용 읽기 토큰은 실행 환경에서만 제공한다. `--read`는 `fields` 또는 `adapter`에서 `--sample`을 대신해 승인한 GET을 한 번 호출한다. HTTPS가 기본이며 로컬 시험의 `127.0.0.1`에서만 HTTP도 허용한다. 복잡한 인증과 페이지 처리는 [제품용 수집기](extensions.ko.md) 또는 [전용 변환 코드 작성](../.agents/skills/immunity-connect/references/bridge.md)을 사용한다. 한 번에 512행을 처리한다.

검토자가 `reviewed/payroll.json`에 정상·제한 사례를 제공하면 `connect`에 `--reviewed reviewed`를 붙인다. 수집과 동일한 실행 주체와 시각을 이용해 관측 모드 후보를 시험한다. `shadow.would_deny`는 예상 거부 건수다. [방어 단계](../.agents/skills/immunity-connect/references/defense.md)에서 실행 전 훅과 검증, 승인, 서명을 별도로 다룬다. `projection` 자체로 현장 권한, 서명된 위험 신호 또는 차단 권한을 만들 수 없다.

## 독립적인 기준 명부로 누락 확인

대상 조직의 자산 원장을 사용한다. 수집 결과를 원장으로 다시 사용하면 연결하지 못한 자산을 찾을 수 없다. `immunity onboard`의 14번은 비활성 설정을 만든다. 위 파일 시험을 이어 하려면 다음을 실행한다.

```bash
printf '%s\n' '{"kind":"records","file":"assets.csv","key":"/id","role":"/role"}' > roster.json
immunity onboard coverage-config office estate reference --roster roster.json --role reports=service
printf 'id,role\npayroll,reports\narchive,reports\n' > reference/assets.csv
immunity --home observer onboard connect payroll-v1/inventory.json --scope reference/scope.json
immunity --home observer onboard coverage --summary --history
immunity --home observer onboard coverage --gaps --resolve reference/scope.json
```

마지막 세 명령은 누락이 있어 종료 코드 2를 낸다. 자산 2개 중 `payroll`은 관측만, `archive`는 미연결이다. `--resolve`는 일치하는 로컬 파일에서 같은 세대의 이름을 표시한다. 기준 명부의 이름은 기본 비교 결과와 비교 알림에 쓰지 않는다. 기존 `connections`에는 개별 설정에 사용한 시스템 ID가 보이므로 운영용 별칭을 사용한다.

- `--role reports=service --require reports=service.read,service.write`는 두 작업을 각각 요구한다. 최근 300초 안의 작업별 검사와 유효한 현장 상태가 필요하다. 거부된 시도도 검사로 집계한다. 이전 다중 작업 기록에 개별 시각이 없으면 확인 건수에 넣지 않는다.
- `--catalog branch`는 한 요소로 구성된 카탈로그 키를 사용한다. 여러 홈은 `connect --scope reference/scope.json --peer east=OBSERVER_HOME`으로 비교한다. 같은 조직의 신뢰한 로컬 SQLite 기록만 읽으며 해당 홈의 플러그인이나 설정은 실행하지 않는다. 원격으로 서명을 재검증하는 기능은 없다.
- `--exports`는 명부와 같은 폴더에 빈 `inventory.json`과 `audit/`를 생성한다. 승인한 역할과 ID에 맞는 파일만 자동 관측한다. `--learn`을 추가하면 `reviewed/역할.json`을 기다린다. 파일을 한 개 더 추가해도 같은 역할의 설계를 재사용한다. 모호한 이름, 심볼릭 링크와 하드 링크는 제외한다. 명부와 학습 자료는 감사 폴더 밖에서 관리한다.

여러 관측 경로가 필요한 경우 `scope.json`에서 한 역할의 배열에 경로를 함께 지정한다. 다음은 원장과 관리 카탈로그가 동일한 생성 ID를 제공하는 경우다.

```json
{"tenant":"office","groups":[{"id":"estate","max_age":3600,
 "roster":{"kind":"records","file":"assets.csv","key":"/id","role":"/role","incarnation":"/created"},
 "profiles":{"reports":[{"system":true,"domain":"service"},
   {"observer":"east","catalog":"branch","channel":"sales","domain":"service",
    "targets":["service.access"],"backend":true,"require_generation":true}]}}]}
```

[지원 명부](managed-assets.ko.md)를 최대 32개 그룹, 자산 4,096개, 경로 16,384개까지 비교한다. `backend`는 스트림의 실제 연결 기록까지 요구한다. [명령 검사](stream-commands.ko.md)를 켠 경우 `service.access`와 함께 `service.read`, `service.write` 등 필요한 작업을 `targets`에 지정할 수 있다. `checked`는 선언한 모든 경로가 충족되고 적어도 한 작업이 확인된 자산 수다. `observe_only`는 관측만 요구한 자산이다. `met`은 선언한 요건의 충족을 뜻하며 모든 업무의 성공을 보장하지 않는다. 최초 설정 시 승인한 경로의 전체 목록과 독립적인 제품 측 결과를 대조한다.

명부가 갑자기 비면 직전 자산과 요구 작업을 유지하고 `unverified`를 기록한다. 같은 설정으로 다시 확인한다. 범위 변경 시 이력은 분리된다. `coverage --history`는 최근 비교 256회 내의 해당 범위와 최대 90 UTC 일의 합계를 표시한다. 일별 개수는 매 확인 시점의 합이므로 평균에는 `polls`를 사용한다. 대시보드와 Prometheus의 `immunity_coverage_assets`, `immunity_coverage_operations`, `immunity_coverage_verified`에서 집계치를 확인한다. 운영자가 허용한 지속 수집에서만 `--interval 30` 등을 사용한다. `--scope` 없이 다시 수집하면 현재 비교 결과를 지운다.

[로컬 API·파일 시험](../tests/test_connect_skill.py) · [작업별 SQLite 검사](../benchmarks/results/coverage-site.json) · [로컬 생성](../benchmarks/results/coverage-local.json) · [OpenAI 생성](../benchmarks/results/coverage-openai.json)

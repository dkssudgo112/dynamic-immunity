# 기업 자산을 한 번에 연결하기

[미지원 제품 연결과 누락 확인](connecting-products.ko.md)에서 감사 필드 매핑, `--scope`와 `--peer`, 작업별 검사와 장기 이력을 확인한다.

이미 OpenTelemetry를 사용한다면 [Collector 파이프라인 연결](telemetry.ko.md)을 이용한다. 한 경로에서 여러 서비스의 로그·지표·추적을 관찰하고 별도 검사기로 실제 적용 여부를 확인한다.

장비를 역할별로 관리한다면 [NetBox·ServiceNow·Ansible·사내 명부에서 자동 연결](managed-assets.ko.md)을 사용한다. 새 자산을 역할별 학습 자료와 중앙·현장 수집 설정에 연결하는 방법을 설명한다.

여러 서비스가 한 수집기나 관리 서버를 쓰면 [관리 시스템에서 자동 등록](catalogs.ko.md)을 먼저 확인한다. 공통 로그 분리, CMDB 대조, Kubernetes 검사, VM·VDI 상태 수집을 지원한다.

[English](inventory.md) · [제품별 배포와 승인](onboarding.ko.md) · [기존 연결 지점](enterprise.ko.md) · [실험 재현](inventory-labs.md)

`immunity onboard connect`는 관리자가 지정한 자산 목록이나 감사 기록 폴더를 반복해서 읽는다. 제품을 식별하고, 기록의 최신성과 작업 유형을 확인한다. 검토된 업무 사례를 추가하면 어댑터와 정책을 설계해 실제 입력에 대조한다. 승인된 현장 엔진이 최근에 호출됐는지도 따로 확인할 수 있다.

## 가장 짧은 시작 방법

운영 데이터가 없는 전용 디렉터리에서 먼저 실행한다. 아래 예제는 로컬 관찰만 시작한다.

```bash
mkdir -p .immunity/exports .immunity/reviewed
python -c 'import json,time; print(json.dumps({"time":int(time.time()),"actor":"sample","event":"read"}))' > .immunity/exports/ledger.jsonl
immunity --home .immunity/observer onboard connect .immunity/exports --tenant example --reviewed .immunity/reviewed
immunity --home .immunity/observer onboard connections --history
```

상시 감시는 첫 번째 `connect` 명령에 `--interval 10`을 더한다. 파일 이름이 시스템 ID다. `ledger.jsonl`과 `reviewed/ledger.json`이 한 쌍이다. ID는 소문자로 시작하며 영문 소문자, 숫자, 점, 밑줄, 하이픈을 최대 64자까지 쓴다. 관찰 폴더에는 자산마다 JSON, JSONL, NDJSON 또는 CSV 파일 하나만 둔다. 목록을 추가하거나 삭제하면 다음 주기에 반영된다. 목록에서 뺀 시스템은 이후 수집과 설계를 중단한다. 이미 설치한 정책의 철회는 현장 운영 절차를 따른다.

| 보고 항목 | 확인한 사실 |
|---|---|
| `total`, `reachable` | 등록된 자산 수와 원본 읽기 및 기본 파싱을 마친 자산 수 |
| `observing` | 해석 가능한 최신 기록이 있는 자산 수. 로그가 조용한 동안 마지막 유효 기록의 기한까지 `idle`로 표시 |
| `activity` | 최근 최대 1,024건의 중복 제거 결과와 작업 종류 수. 이전 창에 8건 이상 있으면 새 작업 종류를 알림 |
| `design`, `shadow` | 어댑터 작성자, 개정 번호, 생성 경로, 새 입력에서의 제한 예상 수와 형식 변화. 업무 결과 라벨이 없으면 정확도를 계산할 수 없음 |
| `monitored`, `healthy_gates` | 상태 확인을 요청한 자산 수와 해당 계약의 일반 배포 노드가 최근 30초 내 정상으로 확인된 수 |
| `recent_gate_checks` | 위 노드 중 같은 버전이 최근 5분 내 실제 작업 검사 요청을 받은 수. 한 번의 호출로 모든 접근 경로를 확인할 수는 없음 |
| `checked_by_target` | 실제 검사한 작업별 자산 수. 같은 자산에서 조회를 여러 번 해도 `database.read`에 한 번만 집계한다. 거부한 검사도 포함한다 |
| `unchecked_by_target` | 서명된 제품 모니터가 선언한 작업 중 5분 내 검사 증거가 없는 작업별 자산 수. 작업 목록을 제공하지 않는 구버전이나 미등록 자산의 누락은 [독립 명부와 비교](connecting-products.ko.md)한다 |
| `attention`, `stages` | 확인이 필요한 자산 수와 사유. `source_error`는 입력·인증, `mapping_required`는 필드 대응, `design_error`는 표본·작성자, `schema_drift`는 형식 변경, `stale`은 오래된 자료를 확인 |

`--require-gates`를 붙이면 모든 자산에 정상인 현장 엔진과 최근 작업 검사가 있어야 종료 코드 0을 받는다. 기본값은 관찰 연결을 검증한다. 요청한 상태 확인이 실패하거나 목록이 비었거나 미해결 항목이 있으면 단발 실행은 2를 반환한다. 반복 모드는 다음 주기에 재시도한다. `onboard connections`는 저장된 마지막 결과만 읽는다. `expired` 또는 `inventory_error`이면 세부 항목은 과거 기록이다. `--history`는 최근 256회 요약과 최대 90일의 UTC 일별 관측 건수를 제공한다. 일별 `observing / total`은 조회한 자산 건수 기준이다. 점검 자체가 멈춘 동안의 시간을 가동 시간으로 계산하지 않는다.

## CMDB, 데이터베이스, API와 전용 수집기

`immunity --home .immunity/observer onboard connect .immunity/systems.json --interval 10`으로 실행한다. 이 목록은 접속 권한을 결정하므로 운영자만 수정하게 한다. 파일명은 목록 기준 상대 경로다. 관찰 디렉터리에 목록이나 검토 자료를 섞지 않는다. 네트워크 주소 검색, 인증 정보 추측, 원격 설치는 수행하지 않는다.

```json
{
  "tenant": "example",
  "systems": [
    {"id":"erp","source":{"file":"exports/erp.ndjson"},"domain":"service"},
    {"id":"billing","source":{"sqlite":"exports/billing.sqlite","table":"audit"},"domain":"database"},
    {"id":"identity","source":{"url":"https://id.example.invalid/admin/realms/office/events","key_env":"DI_PRODUCT_IAM"}},
    {"id":"build","source":{"url":"https://ci.example.invalid/job/release/lastBuild/api/json","auth":"basic","key_env":"DI_PRODUCT_CI"}},
    {"id":"vault","source":{"spec":"vault/spec.json","origin":"https://vault.example.invalid","oauth":"vault/reader"}},
    {"id":"backup","source":{"file":"exports/snapshots.json"},"max_age":86400}
  ]
}
```

- **CSV 자산 목록**은 `--tenant`와 함께 쓴다. 열은 `id,file,url,domain,key_env,auth,envelope` 중 필요한 것만 쓴다. 한 행에 `file` 또는 `url` 하나를 지정한다. JSON 목록과 디렉터리는 최대 4,096개, CSV 목록은 512개까지 받는다.
- **파일과 SQLite**는 JSON 객체·배열, 헤더가 있는 CSV, 한 행 한 객체의 로그와 일반 SQLite 표를 읽는다. 스냅샷은 최대 512건, 파일 2MiB, 한 레코드 64KiB다. 큰 자료는 JSONL을 권장한다. 줄 끝이 없는 마지막 레코드는 다음 주기에 읽는다. 추가 기록의 커서, 파일 교체, 잘린 파일, 중복을 추적한다. SQLite는 읽기 전용이며 임의 SQL이나 뷰는 받지 않는다. `max_age`의 기본값은 300초다. 일별 백업처럼 빈도가 낮은 입력은 개별 설정한다.
- **직접 GET**은 지정한 고정 HTTPS 경로 하나만 읽는다. 로컬 실험에서는 `http://127.0.0.1`도 허용한다. 리다이렉트, URL 내 인증 정보, 쿼리를 허용하지 않는다. 응답은 JSON 객체·배열이며 `"envelope":"/data/items"`로 배열을 지정할 수 있다. `key_env`를 생략하면 익명 조회, 지정하면 기본 Bearer, `auth: basic`이면 `사용자:API토큰` 전체를 환경변수에서 읽는다. `DI_PRODUCT_`로 시작하는 전용 읽기 키를 쓰며 최소 32바이트다. 키 원문은 파일이나 셸 기록에 넣지 않는다.
- **여러 페이지와 토큰 갱신**은 [기존 수집기](extensions.ko.md)를 `spec`과 `origin`으로 지정한다. `oauth`에는 독립적인 읽기 권한 디렉터리를, 고정 키 방식이면 `key_env`를 쓴다. 경로·쿼리 값은 `arguments`에 넣는다. 조직과 시스템 ID가 맞아야 한다. 바이너리 수집기도 동일한 계약을 쓴다. 외부 읽기는 한 번에 최대 8개씩 실행한다.
- **형식 선택**은 [내장 필드 맵](../src/dynamic_immunity/control/adapters.py)을 먼저 검사한다. 제품을 모르면 작업, 주체, 시각의 경로가 각각 하나로 정해지는지 확인한다. 추론은 관찰에만 쓴다. 후보가 여럿이거나 신뢰한 식별자가 없으면 검토가 필요하다. QMP 기록은 신뢰한 로컬 수집기에서 `instance`를 붙인다. Gerrit 커밋 메타데이터는 객체 ID만 식별한다. 실제 푸시 주체는 인증한 서버 훅에서 받는다.

## 자동 학습과 실제 적용

1. `--reviewed` 디렉터리에 [검토한 표본](onboarding.ko.md)을 시스템별 JSON 배열로 넣는다. 또는 자산에 `"design":{"training":"reviewed/erp.json","feedback":"reviewed/erp-updates.jsonl"}`을 지정한다. 원본에서 라벨을 스스로 가져오지 않는다. 모델 호출 없이도 기본 생성기가 동작한다. 외부 호출을 허용할 때만 `--provider openai` 등으로 바꾼다. `onboard providers`에서 먼저 확인한다. 이 경로의 모델 호출 예산은 설계 홈 전체에서 UTC 하루 4회다.
2. 검토한 표본에 `request`가 있으면 등록된 작업에 맞는 기본 훅 또는 제품 전용 콜백을 생성한다. `design.openapi`로 OpenAPI 파일을 지정하고 감사 조회가 여러 개라면 `design.source`로 operationId를 지정한다. `design.fields`로 범주형 입력을 고를 수 있다. 결과는 전용 홈의 `connections/시스템ID/해시/` 아래에 둔다. 관찰용 SDK를 실제 실행 경로에 바로 설치하지 않는다.
3. 훈련에 쓰지 않은 주체로 재현하고 실시간 기록에 대조한다. 검토 자료가 달라지면 다시 설계하고 그대로면 기본 6시간마다 연습한다. 운영 계약은 `"design":{"training":"reviewed/erp.json","intent":"erp/intent.json"}`처럼 조직·작업·신뢰키가 고정된 [배포 계약](onboarding.ko.md#4-독립-검증과-관리자-승인)을 제공한다. 별도 검증, 관리자 결정과 서명, 시범 운영을 거친다. 제품 관리자가 신뢰할 수 있는 실행 전 지점에 서명된 현장 검사와 제품 자체 인가를 함께 연결해야 한다. 복구 작업에는 독립 복구 승인이 필요하다.
4. 일반 노드의 `site.json`에 `"monitor_env":"DI_MONITOR_ERP"`를 추가하고 `onboard watch site.json --port 9461`을 실행한다. 관찰기와 같은 호스트에서만 조회한다. 상태 조회 전용 키는 32바이트 이상으로 준비하고 작업 키·검증 키와 분리한다. 자산의 `monitor` 객체에는 `node`, `port`, `key_env`, `contract`를 지정한다. `contract`는 운영 계약의 64자리 해시다. 요청마다 새 난수와 HMAC으로 상태를 확인하며 검사 횟수를 인위적으로 늘리지 않는다. 서명된 상태, 제품 호출 이력과 작업 결과 검증은 각각 다른 증거다.

## 여러 시스템의 신호 연결

JSON 목록 최상위에 `"forward":"collector.json"`을 지정한다. [수집기 설정](enterprise.ko.md#설치와-데이터-계약)의 `tenant`, `identity_env`, `audience: central`과 소스별 `format`, `zone`, `key_env`, `domain`, `map`이 필요하다. 소스 이름은 시스템 ID와 일치시킨다. 관찰기에서 명시적으로 허용한 신호만 가명 처리하고 서명해 `connections/central.jsonl`에 추가한다. 최근 5분을 벗어난 신호는 전송하지 않는다.

중앙 홈에는 신원 가명화 키를 주지 않는다. 서명된 파일만 별도로 전달해 `control.spool`로 지정하고 중앙 Defender를 실행한다. 파일 하나에는 작성자 하나만 둔다. 전달 확인 후 주기적으로 교체한다. 128MiB에 도달하면 기록을 중단하고 `delivery_error`를 표시한다. 전송 도중 재시작해도 중앙 수신기가 같은 ID를 중복 처리하지 않는다. 오류·복구·제거와 새 작업 알림은 설정된 [알림 채널](../README.ko.md#알림과-승인)의 심각도 설정을 따른다.

### 개별 시스템의 현장 전달

명부의 `systems`에 직접 등록한 자산은 기본적으로 중앙에만 전달한다. 이미 승인한 현장 정책에도 같은 신호가 필요하다면 수집기 전용 파일에 `site_keys`를 추가한다. 예를 들어 현장 `office`에 두 소스만 허용하는 `collector.json`은 다음과 같다.

```json
{
  "tenant": "example",
  "audience": "central",
  "identity_env": "DI_IDENTITY",
  "sources": {
    "identity": {"format":"json","domain":"iam","zone":"login","key_env":"DI_CENTRAL_IAM","map":{"risk":"iam.risk"}},
    "billing": {"format":"json","domain":"database","zone":"finance","key_env":"DI_CENTRAL_DB","map":{"bulk":"database.bulk"}}
  },
  "site_keys": {"office": {"identity":"DI_OFFICE_IAM","billing":"DI_OFFICE_DB"}}
}
```

1. 두 원본은 독립적인 기록이어야 한다. 같은 파일을 다른 경로로 지정해도 서로 다른 신뢰 구역으로 쓸 수 없다. 가명화 키와 소스·수신자별 서명 키는 각각 다른 난수로 준비한다. 파일에는 환경변수 이름만 넣는다.
2. 기존 [현장 노드 설정](enterprise.ko.md#설치와-데이터-계약)에서 `node`와 `audience`는 `office`로 맞춘다. 허용한 소스의 형식·영역·구역·매핑과 가명화 키를 일치시키고 각 `key_env`에 현장용 이름을 쓴다. 중앙은 중앙 전용 서명 키만 받는다. 수집기 설정 파일 자체를 배포하지 않는다.
3. `onboard connect`가 쓰는 `connections/central.jsonl`과 `connections/site-office.jsonl`을 각 수신자의 전용 `spool` 경로로 전달한다. 파일 운반과 순환은 운영자가 맡는다. `site_keys`와 `fleet_sites`의 현장 이름을 분리한다. 관리 명부 전용 파일에는 일반 신호를 섞지 않는다.
4. `emitted`와 `site_emitted.office`는 수집기가 파일에 쓴 건수다. `filtered`는 형식 필터에서 제외된 기록, `unmapped`는 신호로 승인되지 않은 작업이다. `delivery_errors`가 있으면 해당 수신자 파일의 디스크와 권한을 확인하고 다시 수집한다. 서명 검증과 수신 건수는 각 노드의 `control status`에서 확인한다. 정책 적용은 별도로 실제 제품에서 확인한다.

신호 공유를 중단하려면 해당 소스를 `site_keys`에서 제거한다. 이미 작성한 자료, 배포한 정책과 기한이 남은 제한은 각각 별도로 관리한다. 입력 파일의 이전 위치까지 다시 읽지는 않는다.

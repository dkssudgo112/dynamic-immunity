# `immunity onboard` · 제품 연동

[English](cli-onboard.md) · **한국어** · [Dynamic Immunity](../README.ko.md) · [사용 설명서](README.ko.md) · [CLI 레퍼런스](cli.ko.md) · [control](cli-control.ko.md)

`immunity onboard`로 대화형 등록을 시작합니다. 자동화할 때는 아래 하위 명령을 선택합니다. 발견한 자산을 관찰하는 단계에서는 작업을 차단할 수 없습니다. 제품의 실행 경로에 승인된 검사를 연결해야 합니다.

```text
immunity [--home HOME] onboard COMMAND [ARGUMENTS] [OPTIONS]
immunity onboard wizard --help
```

대괄호는 선택 인자, 중괄호는 선택 가능한 값, 말줄임표는 추가 인자를 나타냅니다. 명령 끝에 `-h` 또는 `--help`를 붙여 도움말을 봅니다. 표에 적힌 기본값은 명령행 파서 기준이며 선택한 모드에 따라 추가 조건이 있습니다.

| 작업&nbsp;분류 | 명령 바로가기 |
|---|---|
| [제품 등록](#제품-등록) | [`wizard`](#onboard-wizard) · [`discover`](#onboard-discover) · [`prepare`](#onboard-prepare) · [`inspect`](#onboard-inspect) · [`register`](#onboard-register) · [`list`](#onboard-list) · [`status`](#onboard-status) · [`step`](#onboard-step) · [`watch`](#onboard-watch) · [`review`](#onboard-review) · [`renew`](#onboard-renew) · [`sign`](#onboard-sign) · [`check`](#onboard-check) · [`collect`](#onboard-collect) · [`remove`](#onboard-remove) |
| [사용자 지정 어댑터](#사용자-지정-어댑터) | [`fields`](#onboard-fields) · [`adapter`](#onboard-adapter) · [`adapter-test`](#onboard-adapter-test) · [`skill`](#onboard-skill) · [`plugins`](#onboard-plugins) · [`plugin-install`](#onboard-plugin-install) · [`providers`](#onboard-providers) · [`kit`](#onboard-kit) · [`pull`](#onboard-pull) · [`oauth-init`](#onboard-oauth-init) · [`oauth-status`](#onboard-oauth-status) |
| [명부와 검사 범위](#명부와-검사-범위) | [`connect`](#onboard-connect) · [`receive`](#onboard-receive) · [`connections`](#onboard-connections) · [`coverage-config`](#onboard-coverage-config) · [`coverage`](#onboard-coverage) · [`member-id`](#onboard-member-id) · [`fleet-draft`](#onboard-fleet-draft) · [`fleet-config`](#onboard-fleet-config) · [`fleet-gate-config`](#onboard-fleet-gate-config) |
| [OpenTelemetry](#opentelemetry) | [`telemetry-config`](#onboard-telemetry-config) · [`telemetry-check`](#onboard-telemetry-check) · [`telemetry-bind`](#onboard-telemetry-bind) · [`telemetry-id`](#onboard-telemetry-id) |
| [호스트와 세션](#호스트와-세션) | [`host-config`](#onboard-host-config) · [`host-check`](#onboard-host-check) · [`host-bind`](#onboard-host-bind) · [`session-config`](#onboard-session-config) · [`ship`](#onboard-ship) · [`driver`](#onboard-driver) · [`monitor`](#onboard-monitor) |
| [데이터베이스](#데이터베이스) | [`database-config`](#onboard-database-config) · [`database-check`](#onboard-database-check) · [`database-apps`](#onboard-database-apps) · [`database-views`](#onboard-database-views) |
| [캐시와 SQL 검사](#캐시와-sql-검사) | [`cache-module`](#onboard-cache-module) · [`cache-acl`](#onboard-cache-acl) · [`cache-stats`](#onboard-cache-stats) · [`script-review`](#onboard-script-review) · [`script-id`](#onboard-script-id) · [`statement-id`](#onboard-statement-id) |
| [TCP 세션과 클라이언트](#tcp-세션과-클라이언트) | [`stream-config`](#onboard-stream-config) · [`stream-check`](#onboard-stream-check) · [`stream-profile`](#onboard-stream-profile) · [`stream-socket`](#onboard-stream-socket) · [`stream-agent-profile`](#onboard-stream-agent-profile) · [`stream-windows-init`](#onboard-stream-windows-init) · [`stream-endpoint`](#onboard-stream-endpoint) · [`stream-agent`](#onboard-stream-agent) |
| [Envoy와 인그레스](#envoy와-인그레스) | [`mesh-config`](#onboard-mesh-config) · [`mesh-check`](#onboard-mesh-check) · [`mesh-proxy`](#onboard-mesh-proxy) · [`haproxy-spec`](#onboard-haproxy-spec) · [`haproxy-config`](#onboard-haproxy-config) · [`haproxy-agent`](#onboard-haproxy-agent) · [`pod-spec`](#onboard-pod-spec) · [`pod-config`](#onboard-pod-config) · [`pod-admission`](#onboard-pod-admission) |
| [가상 머신](#가상-머신) | [`libvirt-config`](#onboard-libvirt-config) · [`libvirt-check`](#onboard-libvirt-check) |
| [원격 데스크톱](#원격-데스크톱) | [`guacamole-config`](#onboard-guacamole-config) · [`guacamole-check`](#onboard-guacamole-check) · [`guacamole-build`](#onboard-guacamole-build) |
| [백업과 복구](#백업과-복구) | [`restic-draft`](#onboard-restic-draft) · [`restic-config`](#onboard-restic-config) |

## 제품 등록

[관련 안내](onboarding.ko.md) · [명령 목록으로](#immunity-onboard--제품-연동)

### `onboard wizard`

단계별로 제품을 등록합니다. 옵션을 모두 지정하면 비대화형으로 실행할 수 있습니다.

`immunity onboard wizard [OPTIONS] [DIRECTORY]`

| 옵션 | 동작과 값 |
|---|---|
| `--tenant TENANT` | 테넌트 ID |
| `--system SYSTEM` | 시스템 ID |
| `--training TRAINING` | 검토된 학습 자료 |
| `--intent INTENT` | 역할별 설정에 필요한 명세, 신뢰 설정과 노드 |
| `--openapi OPENAPI` | 로컬 OpenAPI 문서 |
| `--plugin PLUGIN` | 내장 플러그인 ID 또는 검토한 매니페스트 경로 |
| `--sha256 SHA256` | 독립 검토한 입력의 SHA-256 해시 |
| `--source SOURCE` | 대조용 감사 GET 작업 ID |
| `--provider PROVIDER` | 로컬 생성, Defender 또는 승인한 작성자 선택 |
| `--fallback FALLBACK` | 대체 작성자 · 반복 가능 |
| `--reviewer REVIEWER` | 독립 검토자 |
| `--reviewer-model REVIEWER_MODEL` | 독립 검토용 모델 |
| `--model MODEL` | 모델 ID |
| `--calls-per-day CALLS_PER_DAY` | 일일 작성 요청 한도 · 기본값은 제한 없음 |
| `--research` | 정기 연구용 모델 호출 허용 |
| `--example` | 로컬에서 관찰용 합성 자료 준비 |
| `--register` | 설계를 시험하고 예약 작업에 등록 |
| `--non-interactive` | 사용자에게 묻지 않고 지정한 입력만 사용 |

### `onboard discover`

오프라인 기록 배열에서 제품과 지원 작업을 추정합니다.

`immunity onboard discover [OPTIONS] RECORDS`

| 옵션 | 동작과 값 |
|---|---|
| `--openapi OPENAPI` | 로컬 OpenAPI 문서 |

### `onboard prepare`

비밀값 없이 역할별 설정 양식을 새 디렉터리에 만듭니다.

`immunity onboard prepare INTENT DIRECTORY`

### `onboard inspect`

모델을 호출하지 않고 검토한 표본으로 등록 정보를 확인합니다.

`immunity onboard inspect SPEC SAMPLES`

### `onboard register`

설계 작업을 등록하고 어댑터를 즉시 시험합니다.

`immunity onboard register CONFIG`

### `onboard list`

현재 설치 환경의 등록 ID와 최근 결과를 나열합니다.

`immunity onboard list`

### `onboard status`

현재 역할과 로컬 배포 버전을 확인합니다.

`immunity onboard status CONFIG`

### `onboard step`

사전 설정한 역할로 한 번 실행합니다.

`immunity onboard step CONFIG`

### `onboard watch`

중단할 때까지 역할을 반복 실행합니다. 사람의 승인 단계는 유지합니다.

`immunity onboard watch [OPTIONS] CONFIG`

| 옵션 | 동작과 값 |
|---|---|
| `--interval INTERVAL` | 반복 실행 간격(초) · 기본값 `5` |
| `--port PORT` | 시험·운영 현장에서 서명된 작업 검사 제공 |

### `onboard review`

검토 대기 중인 서명된 어댑터와 조건, 평가 내역을 확인합니다.

`immunity onboard review CONFIG`

### `onboard renew`

만료된 검증을 반복하거나 새 승인을 요청합니다.

`immunity onboard renew CONFIG`

### `onboard sign`

별도 검토 환경에서 승인된 요청에 추가 서명합니다.

`immunity onboard sign CONFIG TICKET KEY`

### `onboard check`

표준 입력의 인증된 JSON으로 단일 작업을 검사합니다.

`immunity onboard check CONFIG`

### `onboard collect`

관측과 일치하는 인증된 제어 신호를 출력합니다.

`immunity onboard collect CONFIG DESTINATION`

### `onboard remove`

지정한 등록 항목의 예약 설계 작업을 중단합니다.

`immunity onboard remove IDENTIFIER`

## 사용자 지정 어댑터

[관련 안내](connecting-products.ko.md) · [명령 목록으로](#immunity-onboard--제품-연동)

### `onboard fields`

이벤트 값은 숨기고 필드 경로와 자료형을 확인합니다.

`immunity onboard fields [OPTIONS]`

하나를 반드시 선택합니다　`--sample`, `--read`.

| 옵션 | 동작과 값 |
|---|---|
| `--sample SAMPLE` | 로컬 JSON, JSONL, NDJSON, CSV 표본 |
| `--read` | 승인된 GET 주소에서 한 번 읽기 |
| `--envelope ENVELOPE` | JSON 안의 목록 경로 |
| `--url URL` | 승인된 감사 조회 URL |
| `--key-env KEY_ENV` | 인증 정보가 담긴 환경 변수명. 비밀값 직접 입력 금지 |
| `--openapi OPENAPI` | 로컬 OpenAPI 문서 |
| `--operation OPERATION` | 감사 기록 조회용 OpenAPI 작업 ID |

### `onboard adapter`

명시한 필드로 관찰용 어댑터를 만듭니다.

`immunity onboard adapter --event EVENT --actor ACTOR --time TIME [OPTIONS] TENANT SYSTEM DIRECTORY`

하나를 반드시 선택합니다　`--sample`, `--read`.

| 옵션 | 동작과 값 |
|---|---|
| `--sample SAMPLE` | 로컬 JSON, JSONL, NDJSON, CSV 표본 |
| `--read` | 승인된 GET 주소에서 한 번 읽기 |
| `--envelope ENVELOPE` | JSON 안의 목록 경로 |
| `--url URL` | 승인된 감사 조회 URL |
| `--key-env KEY_ENV` | 인증 정보가 담긴 환경 변수명. 비밀값 직접 입력 금지 |
| `--openapi OPENAPI` | 로컬 OpenAPI 문서 |
| `--operation OPERATION` | 감사 기록 조회용 OpenAPI 작업 ID |
| `--file FILE` | 새 디렉터리의 실시간 내보내기 파일명 |
| `--domain DOMAIN` | 신호 영역 · 기본값 `service` · `agent`, `backup`, `cloud`, `database`, `gerrit`, `host`, `iam`, `jenkins`, `mcp`, `network`, `pam`, `recovery`, `service`, `vdi`, `virtualization`, `web` |
| `--max-age MAX_AGE` | 최대 유효 기간(초) · 기본값 `300` |
| `--event EVENT` | 이벤트 필드 경로 · **필수** |
| `--actor ACTOR` | 작업자 필드 경로 · **필수** |
| `--time TIME` | 시각 필드 경로 · **필수** |
| `--milliseconds` | 정수 시각을 밀리초로 해석 |

### `onboard adapter-test`

제품에 접속하지 않고 다른 로컬 표본으로 매핑을 검증합니다.

`immunity onboard adapter-test [OPTIONS] INVENTORY SAMPLE`

| 옵션 | 동작과 값 |
|---|---|
| `--envelope ENVELOPE` | JSON 안의 목록 경로 |

### `onboard skill`

애플리케이션 작업 공간에 전용 어댑터 제작 스킬을 설치합니다.

`immunity onboard skill [OPTIONS] PROJECT`

| 옵션 | 동작과 값 |
|---|---|
| `--agent AGENT` | 설치 대상 코딩 에이전트 · 기본값 `codex` · `codex`, `claude`, `agy` |

### `onboard plugins`

기본 연동 기능 또는 로컬 플러그인과 레지스트리를 확인합니다.

`immunity onboard plugins [MANIFEST]`

### `onboard plugin-install`

해시로 확인한 매니페스트를 비활성 상태로 설치합니다.

`immunity onboard plugin-install --sha256 SHA256 MANIFEST DIRECTORY`

| 옵션 | 동작과 값 |
|---|---|
| `--sha256 SHA256` | 독립 검토한 입력의 SHA-256 해시 · **필수** |

### `onboard providers`

사용 가능한 작성자를 확인합니다. 연결 시험은 따로 지정합니다.

`immunity onboard providers [OPTIONS]`

| 옵션 | 동작과 값 |
|---|---|
| `--probe PROBE` | 선택한 작성자에 합성 자료로 실제 호출. 비용 발생 가능 |
| `--model MODEL` | 모델 ID |

### `onboard kit`

제품 전용 Python 클라이언트와 감사 수집기, 실행 훅을 생성합니다.

`immunity onboard kit SPEC DIRECTORY`

### `onboard pull`

분류 전 API·바이너리 이벤트를 비공개 검토함으로 가져옵니다.

`immunity onboard pull --origin ORIGIN [OPTIONS] SPEC DIRECTORY`

하나를 반드시 선택합니다　`--key-env`, `--oauth`.

| 옵션 | 동작과 값 |
|---|---|
| `--origin ORIGIN` | 승인한 서비스 주소 · **필수** |
| `--key-env KEY_ENV` | 인증 정보가 담긴 환경 변수명. 비밀값 직접 입력 금지 |
| `--oauth OAUTH` | 제품 조회 권한 디렉터리 |
| `--parameters PARAMETERS` | 승인된 요청 파라미터를 담은 로컬 JSON |
| `--interval INTERVAL` | 반복 간격. 최소 10초 |

### `onboard oauth-init`

승인한 제품 접근 권한을 새 비공개 디렉터리에 연결합니다.

`immunity onboard oauth-init --role ROLE --origin ORIGIN --client-id CLIENT_ID --refresh-env REFRESH_ENV --token-url TOKEN_URL [OPTIONS] SPEC DIRECTORY`

| 옵션 | 동작과 값 |
|---|---|
| `--role ROLE` | 제품에 접근할 역할 · **필수** · `reader`, `service` |
| `--origin ORIGIN` | 승인한 서비스 주소 · **필수** |
| `--client-id CLIENT_ID` | OAuth 클라이언트 ID · **필수** |
| `--refresh-env REFRESH_ENV` | 갱신 토큰을 담은 환경 변수명 · **필수** |
| `--token-url TOKEN_URL` | OAuth 토큰 발급 주소 · **필수** |
| `--secret-env SECRET_ENV` | 클라이언트 비밀값을 담은 환경 변수명 |

### `onboard oauth-status`

제품 접근 권한의 상태, 만료와 세대만 표시합니다.

`immunity onboard oauth-status DIRECTORY`

## 명부와 검사 범위

[관련 안내](inventory.ko.md) · [명령 목록으로](#immunity-onboard--제품-연동)

### `onboard connect`

승인된 자산 명부 또는 감사 기록 디렉터리를 동기화합니다.

`immunity onboard connect [OPTIONS] INVENTORY`

| 옵션 | 동작과 값 |
|---|---|
| `--tenant TENANT` | 테넌트 ID |
| `--reviewed REVIEWED` | 검토한 학습 자료를 담은 별도 신뢰 디렉터리 |
| `--require-gates` | 모든 시스템에 최근 작업 검사 기록 요구 |
| `--scope SCOPE` | 독립 명부와 필수 검사 범위 |
| `--peer NAME=HOME` | 같은 조직에서 신뢰하는 추가 관측기 홈 · 반복 가능 |
| `--interval INTERVAL` | 명부 동기화 주기. 최소 10초 |
| `--provider PROVIDER` | 공급자 또는 등록한 작성자 · 기본값 `local` |

### `onboard receive`

전용 mTLS 리스너를 열고 승인된 명부를 감시합니다.

`immunity onboard receive [OPTIONS] INVENTORY`

| 옵션 | 동작과 값 |
|---|---|
| `--tenant TENANT` | 테넌트 ID |
| `--reviewed REVIEWED` | 검토한 학습 자료를 담은 별도 신뢰 디렉터리 |
| `--require-gates` | 모든 시스템에 최근 작업 검사 기록 요구 |
| `--scope SCOPE` | 독립 명부와 필수 검사 범위 |
| `--peer NAME=HOME` | 같은 조직에서 신뢰하는 추가 관측기 홈 · 반복 가능 |
| `--interval INTERVAL` | 명부 동기화 주기. 최소 10초 · 기본값 `10` |
| `--provider PROVIDER` | 공급자 또는 등록한 작성자 · 기본값 `local` |

### `onboard connections`

제품에 직접 요청하지 않고 명부와 연결 상태를 확인합니다.

`immunity onboard connections [OPTIONS]`

| 옵션 | 동작과 값 |
|---|---|
| `--history` | 최근 검사와 일별 이력 포함 |

### `onboard coverage-config`

등록 및 작업 검사 결과와 대조할 독립 기준 명부를 준비합니다.

`immunity onboard coverage-config --roster ROSTER --role ROLE=DOMAIN [OPTIONS] TENANT GROUP DIRECTORY`

다음 중 최대 하나를 선택합니다　`--catalog`, `--exports`.

| 옵션 | 동작과 값 |
|---|---|
| `--roster ROSTER` | 승인된 구성원 명부 · **필수** |
| `--role ROLE=DOMAIN` | 역할과 작업 영역 연결 · **필수** · 반복 가능 |
| `--require VALUE` | `ROLE=DOMAIN.OP` · 작업 여러 개는 등호 뒤에 쉼표로 구분합니다. 선택한 역할에 필요한 작업 · 반복 가능 |
| `--catalog CATALOG` | 구성원 식별자 하나로 대상 카탈로그 대조 |
| `--exports` | 일치하는 감사 파일을 비공개 디렉터리에 등록 |
| `--learn` | 검토한 역할 파일로 관찰 전용 어댑터 학습 |

### `onboard coverage`

제품에 다시 접속하지 않고 직전 범위 비교 결과를 조회합니다.

`immunity onboard coverage [OPTIONS]`

| 옵션 | 동작과 값 |
|---|---|
| `--gaps` | 검사 누락 또는 미완료 대상만 표시 |
| `--summary` | 경로를 숨기고 집계만 표시 |
| `--resolve SCOPE` | 로컬 기준 명부에서 현재 이름 확인 |
| `--history` | 최근 검사와 일별 이력 포함 |

### `onboard member-id`

표준 입력의 JSON 배열로 명부 구성원 ID를 계산합니다.

`immunity onboard member-id TENANT GROUP`

### `onboard fleet-draft`

승인된 명부를 읽고 관찰 설정 초안을 작성합니다.

`immunity onboard fleet-draft INVENTORY OUTPUT`

### `onboard fleet-config`

승인된 관리 프로필의 서명 채널을 준비합니다.

`immunity onboard fleet-config [OPTIONS] INVENTORY OUTPUT`

| 옵션 | 동작과 값 |
|---|---|
| `--site NODE=CHANNEL[,CHANNEL]` | 대상 현장 또는 채널 지정 · 반복 가능 |
| `--guard NODE` | 현장별 서명 명부 발행과 작업 이력 확인 · 반복 가능 |

### `onboard fleet-gate-config`

승인된 채널로 비활성 현장 설정 파일을 만듭니다.

`immunity onboard fleet-gate-config --port PORT --exchange EXCHANGE --cert CERT --key KEY --client-ca CLIENT_CA --dns-suffix DNS_SUFFIX [OPTIONS] INVENTORY SITE OUTPUT`

| 옵션 | 동작과 값 |
|---|---|
| `--listen LISTEN` | 리스너 바인딩 주소 · 기본값 `127.0.0.1` |
| `--port PORT` | 리스너 또는 접속 대상 포트 · **필수** |
| `--exchange EXCHANGE` | 산출물 교환 경로 · **필수** |
| `--cert CERT` | TLS 인증서 경로 · **필수** |
| `--key KEY` | TLS 개인 키 파일 경로 · **필수** |
| `--client-ca CLIENT_CA` | 클라이언트 인증용 CA · **필수** |
| `--dns-suffix DNS_SUFFIX` | 클라이언트 인증서 전용 DNS 접미사 · **필수** |
| `--sensors SENSORS` | 현장 센서 권한 파일 |

## OpenTelemetry

[관련 안내](telemetry.ko.md) · [명령 목록으로](#immunity-onboard--제품-연동)

### `onboard telemetry-config`

Collector와 수신기 설정을 생성합니다. 서비스를 자동으로 시작하지 않습니다.

`immunity onboard telemetry-config --endpoint ENDPOINT --peer PEER [OPTIONS] TENANT GROUP DIRECTORY`

다음 중 최대 하나를 선택합니다　`--pipeline`, `--all-pipelines`.

| 옵션 | 동작과 값 |
|---|---|
| `--endpoint ENDPOINT` | 서비스 또는 수신기 주소 · **필수** |
| `--peer PEER` | 허용할 상대 인증서 신원 · **필수** |
| `--listen LISTEN` | 리스너 바인딩 주소 · 기본값 `127.0.0.1` |
| `--instances` | 리소스별 서비스 인스턴스 ID 필수 |
| `--max-age MAX_AGE` | 최대 유효 기간(초) · 기본값 `300` |
| `--retire-after RETIRE_AFTER` | 연결되지 않은 비활성 리소스의 보존 시간(초). 0이면 유지 · 기본값 `0` |
| `--error-limit ERROR_LIMIT` | 60초간 오류 수 기준. 0이면 비활성 · 기본값 `0` |
| `--member-limit MEMBER_LIMIT` | 그룹의 최대 구성원 수 · 기본값 `512` |
| `--required REQUIRED` | 필수 텔레메트리 신호 · 반복 가능 · `logs`, `metrics`, `traces` |
| `--grpc-port GRPC_PORT` | Collector의 gRPC 포트 |
| `--http-port HTTP_PORT` | Collector의 HTTP 포트 |
| `--host ALIAS` | 해당 별칭으로 로컬 CPU와 메모리 지표 수집 |
| `--nginx ALIAS=PORT` | 루프백 nginx 지표 수집 · 반복 가능 |
| `--redis ALIAS=PORT` | 루프백 Redis 지표 수집 · 반복 가능 |
| `--attach ATTACH` | 기존 Collector 설정을 오프라인에서 읽기 |
| `--pipeline PIPELINE` | 사용할 Collector 파이프라인 · 반복 가능 |
| `--all-pipelines` | 모든 로그·지표·트레이스 파이프라인 포함 |

### `onboard telemetry-check`

생성한 설정과 기존 Collector 설정의 해시를 확인합니다.

`immunity onboard telemetry-check [OPTIONS] DIRECTORY`

| 옵션 | 동작과 값 |
|---|---|
| `--base BASE` | 기존 Collector 설정 파일 |

### `onboard telemetry-bind`

현장 업무와 관측한 리소스를 오프라인에서 연결합니다.

`immunity onboard telemetry-bind --site PORT=FILE INVENTORY OUTPUT`

| 옵션 | 동작과 값 |
|---|---|
| `--site PORT=FILE` | 대상 현장 또는 채널 지정 · **필수** · 반복 가능 |

### `onboard telemetry-id`

표준 입력의 리소스 속성과 인증서 정보로 리소스 ID를 계산합니다.

`immunity onboard telemetry-id [OPTIONS] TENANT GROUP`

| 옵션 | 동작과 값 |
|---|---|
| `--instances` | 리소스별 서비스 인스턴스 ID 필수 |

## 호스트와 세션

[관련 안내](sessions.ko.md) · [명령 목록으로](#immunity-onboard--제품-연동)

### `onboard host-config`

수신기와 여러 운영체제에서 사용할 감사 설정을 준비합니다.

`immunity onboard host-config --endpoint ENDPOINT --dns-suffix DNS_SUFFIX [OPTIONS] TENANT GROUP DIRECTORY`

| 옵션 | 동작과 값 |
|---|---|
| `--endpoint ENDPOINT` | 서비스 또는 수신기 주소 · **필수** |
| `--listen LISTEN` | 리스너 바인딩 주소 · 기본값 `127.0.0.1` |
| `--dns-suffix DNS_SUFFIX` | 클라이언트 인증서 전용 DNS 접미사 · **필수** |
| `--peer PEER` | 허용할 상대 인증서 신원 · 반복 가능 |
| `--windows ALIAS=CHANNEL` | Windows 이벤트 채널 · 반복 가능 |
| `--linux ALIAS=UNIT.service` | Linux systemd 유닛 · 반복 가능 |
| `--macos ALIAS=SUBSYSTEM` | macOS 로그 서브시스템 · 반복 가능 |
| `--inputs INPUTS` | 추가 비공개 입력 설정 |
| `--max-age MAX_AGE` | 최대 유효 기간(초) · 기본값 `120` |
| `--member-limit MEMBER_LIMIT` | 그룹의 최대 구성원 수 · 기본값 `512` |

### `onboard host-check`

전송과 수집 위치 변경 없이 로컬 리더를 시험합니다.

`immunity onboard host-check CONFIG`

### `onboard host-bind`

호스트 리스너를 신뢰한 명부와 호스트 역할에 연결합니다.

`immunity onboard host-bind INVENTORY DIRECTORY_INVENTORY OUTPUT`

### `onboard session-config`

접속 명부에서 세션 관찰용 현장 설정을 만듭니다.

`immunity onboard session-config [OPTIONS] INVENTORY SITE OUTPUT`

| 옵션 | 동작과 값 |
|---|---|
| `--zone ZONE` | 신뢰 구역 |

### `onboard ship`

선별한 로컬 기록을 지정된 mTLS 수신기로 전송합니다.

`immunity onboard ship [OPTIONS] CONFIG`

| 옵션 | 동작과 값 |
|---|---|
| `--interval INTERVAL` | 읽기와 재시도 간격. 최소 10초 |

### `onboard driver`

모듈을 적재하지 않고 선택형 Linux 센서의 Kbuild 프로젝트를 생성합니다.

`immunity onboard driver [OPTIONS] DIRECTORY`

| 옵션 | 동작과 값 |
|---|---|
| `--sources SOURCES` | 센서 소스 디렉터리 · 기본값 `drivers/linux` |
| `--capacity CAPACITY` | 이벤트 버퍼 용량 · 기본값 `128` |

### `onboard monitor`

로컬 허용 목록에 따라 Linux 드라이버 이벤트를 읽습니다.

`immunity onboard monitor [OPTIONS] CONFIG`

| 옵션 | 동작과 값 |
|---|---|
| `--interval INTERVAL` | 반복 실행 간격(초) |
| `--frames` | 제어 계층에서 수신할 프레임만 출력 |

## 데이터베이스

[관련 안내](databases.ko.md) · [명령 목록으로](#immunity-onboard--제품-연동)

### `onboard database-config`

접속 전에 PostgreSQL·MySQL 수집 명부를 준비합니다.

`immunity onboard database-config --driver DRIVER --host HOST --catalog CATALOG --prefix PREFIX --ca CA --username-env USERNAME_ENV --key-env KEY_ENV [OPTIONS] TENANT GROUP OUTPUT`

| 옵션 | 동작과 값 |
|---|---|
| `--driver DRIVER` | DB 드라이버 · **필수** · `postgresql`, `mysql` |
| `--host HOST` | 데이터베이스 호스트 · **필수** |
| `--catalog CATALOG` | 카탈로그 ID · **필수** |
| `--prefix PREFIX` | 선택할 이름의 접두사 · **필수** |
| `--ca CA` | 신뢰할 CA 인증서 묶음 · **필수** |
| `--username-env USERNAME_ENV` | 사용자 이름이 담긴 환경 변수명 · **필수** |
| `--key-env KEY_ENV` | 인증 정보가 담긴 환경 변수명. 비밀값 직접 입력 금지 · **필수** |
| `--port PORT` | 리스너 또는 접속 대상 포트 |
| `--max-age MAX_AGE` | 최대 유효 기간(초) · 기본값 `120` |
| `--activity` | 활동 집계값 수집 |
| `--notify-above NOTIFY_ABOVE` | 초당 활동량 알림 기준 · 기본값 `0` |
| `--channel CHANNEL` | 근거 수집 채널 |
| `--zone ZONE` | 신뢰 구역 |
| `--map EVENT=database.FACT` | 제품 이벤트와 신호 연결 · 반복 가능 |

### `onboard database-check`

승인된 TLS 연결로 명부를 한 번 조회합니다. 기록은 보관하지 않습니다.

`immunity onboard database-check INVENTORY`

### `onboard database-apps`

현재 접근 권한이 있는 DB에 대한 애플리케이션 프로필을 준비합니다.

`immunity onboard database-apps --node NODE --endpoint ENDPOINT --dns-suffix DNS_SUFFIX --username-env USERNAME_ENV --key-env KEY_ENV INVENTORY GROUP DIRECTORY`

| 옵션 | 동작과 값 |
|---|---|
| `--node NODE` | 현장 노드 ID · **필수** |
| `--endpoint ENDPOINT` | 서비스 또는 수신기 주소 · **필수** |
| `--dns-suffix DNS_SUFFIX` | 클라이언트 인증서 전용 DNS 접미사 · **필수** |
| `--username-env USERNAME_ENV` | 사용자 이름이 담긴 환경 변수명 · **필수** |
| `--key-env KEY_ENV` | 인증 정보가 담긴 환경 변수명. 비밀값 직접 입력 금지 · **필수** |

### `onboard database-views`

직접 접속용 SQL 뷰와 권한을 검사할 작업자 설정을 생성합니다.

`immunity onboard database-views [OPTIONS] PROFILE RULES DIRECTORY`

| 옵션 | 동작과 값 |
|---|---|
| `--all` | 디렉터리의 전체 프로필 준비 |

## 캐시와 SQL 검사

[관련 안내](stream-commands.ko.md) · [명령 목록으로](#immunity-onboard--제품-연동)

### `onboard cache-module`

Redis·Valkey 모듈 설치에 필요한 입력 파일을 준비합니다.

`immunity onboard cache-module --sha256 SHA256 INVENTORY CHANNEL USER DIRECTORY`

| 옵션 | 동작과 값 |
|---|---|
| `--sha256 SHA256` | 독립 검토한 입력의 SHA-256 해시 · **필수** |

### `onboard cache-acl`

검토한 채널로 비활성 ACL 사용자 설정을 미리 봅니다.

`immunity onboard cache-acl --sha256 SHA256 INVENTORY CHANNEL USER`

| 옵션 | 동작과 값 |
|---|---|
| `--sha256 SHA256` | 독립 검토한 입력의 SHA-256 해시 · **필수** |

### `onboard cache-stats`

표준 입력의 INFO commandstats와 채널 관측값을 비교합니다.

`immunity onboard cache-stats --sha256 SHA256 INVENTORY CHANNEL`

| 옵션 | 동작과 값 |
|---|---|
| `--sha256 SHA256` | 독립 검토한 입력의 SHA-256 해시 · **필수** |

### `onboard script-review`

표준 입력으로 받은 캐시 스크립트를 실행 없이 분석합니다.

`immunity onboard script-review`

### `onboard script-id`

표준 입력으로 받은 Lua 원본 바이트의 해시를 계산합니다.

`immunity onboard script-id`

### `onboard statement-id`

표준 입력으로 받은 SQL 원본 바이트의 해시를 계산합니다.

`immunity onboard statement-id`

## TCP 세션과 클라이언트

[관련 안내](stream-access.ko.md) · [명령 목록으로](#immunity-onboard--제품-연동)

### `onboard stream-config`

서버가 먼저 응답하는 연결을 포함한 TCP 세션의 지속 검사를 설정합니다.

`immunity onboard stream-config --role ROLE=CHANNEL --node NODE --zone ZONE --service-suffix SERVICE_SUFFIX --plan PLAN [OPTIONS] TENANT GROUP DIRECTORY`

하나를 반드시 선택합니다　`--roster`, `--namespace`.

| 옵션 | 동작과 값 |
|---|---|
| `--roster ROSTER` | 승인된 구성원 명부 |
| `--namespace NAMESPACE` | Kubernetes 네임스페이스 |
| `--api API` | Kubernetes API 주소 |
| `--ca CA` | 신뢰할 CA 인증서 묶음 |
| `--key-env KEY_ENV` | 인증 정보가 담긴 환경 변수명. 비밀값 직접 입력 금지 |
| `--role-label ROLE_LABEL` | 역할을 나타내는 리소스 레이블 · 기본값 `dynamic-immunity.io/role` |
| `--role ROLE=CHANNEL` | 역할 또는 역할과 채널의 연결 · **필수** · 반복 가능 |
| `--node NODE` | 현장 노드 ID · **필수** |
| `--zone ZONE` | 신뢰 구역 · **필수** |
| `--service-suffix SERVICE_SUFFIX` | 서비스 DNS 접미사 · **필수** |
| `--plan PLAN` | 검토한 접속 계획 · **필수** |
| `--share-attempts` | 시도 기록을 가명 처리해 중앙에 전송 |
| `--reader VALUE` | `CERT=CHANNEL` · 채널 여러 개는 쉼표로 구분합니다. 선택한 채널에 클라이언트 인증서를 연결해 비공개 탐색 허용 · 반복 가능 |

### `onboard stream-check`

백엔드에 접속하지 않고 승인된 명부를 확인합니다.

`immunity onboard stream-check INVENTORY`

### `onboard stream-profile`

서비스 하나에 대한 mTLS 클라이언트 설정을 만듭니다.

`immunity onboard stream-profile --sha256 SHA256 [OPTIONS] INVENTORY MEMBER OUTPUT`

| 옵션 | 동작과 값 |
|---|---|
| `--sha256 SHA256` | 독립 검토한 입력의 SHA-256 해시 · **필수** |
| `--loopback` | 인증서 이름을 확인하며 루프백으로 접속 |

### `onboard stream-socket`

검토한 목적지에만 연결하는 전용 Unix 소켓을 엽니다.

`immunity onboard stream-socket --sha256 SHA256 --tls-dir TLS_DIR PROFILE SOCKET`

| 옵션 | 동작과 값 |
|---|---|
| `--sha256 SHA256` | 독립 검토한 입력의 SHA-256 해시 · **필수** |
| `--tls-dir TLS_DIR` | TLS 인증서와 키 전용 디렉터리 · **필수** |

### `onboard stream-agent-profile`

인증서 하나에 대한 서비스 명부 클라이언트를 준비합니다.

`immunity onboard stream-agent-profile --sha256 SHA256 [OPTIONS] INVENTORY CERT OUTPUT`

| 옵션 | 동작과 값 |
|---|---|
| `--sha256 SHA256` | 독립 검토한 입력의 SHA-256 해시 · **필수** |
| `--loopback` | 인증서 이름을 확인하며 루프백으로 접속 |

### `onboard stream-windows-init`

Windows 계정 전용 에이전트 디렉터리와 TLS 폴더를 만듭니다.

`immunity onboard stream-windows-init DIRECTORY`

### `onboard stream-endpoint`

비공개 에이전트 디렉터리에서 실행 중인 Windows 서비스 파이프를 조회합니다.

`immunity onboard stream-endpoint --sha256 SHA256 DIRECTORY MEMBER`

| 옵션 | 동작과 값 |
|---|---|
| `--sha256 SHA256` | 독립 검토한 입력의 SHA-256 해시 · **필수** |

### `onboard stream-agent`

인증된 명부와 Unix 소켓 또는 Windows 파이프를 동기화합니다.

`immunity onboard stream-agent --sha256 SHA256 --tls-dir TLS_DIR [OPTIONS] PROFILE DIRECTORY`

| 옵션 | 동작과 값 |
|---|---|
| `--sha256 SHA256` | 독립 검토한 입력의 SHA-256 해시 · **필수** |
| `--tls-dir TLS_DIR` | TLS 인증서와 키 전용 디렉터리 · **필수** |
| `--interval INTERVAL` | 반복 실행 간격(초) · 기본값 `5` |

## Envoy와 인그레스

[관련 안내](mesh.ko.md) · [명령 목록으로](#immunity-onboard--제품-연동)

### `onboard mesh-config`

승인한 Envoy 서비스 명부의 접근 검사를 설정합니다.

`immunity onboard mesh-config --role ROLE=CHANNEL:http|tcp --node NODE --zone ZONE --proxy-cert PROXY_CERT --service-suffix SERVICE_SUFFIX --clients CLIENTS --origin ORIGIN --tls-dir TLS_DIR [OPTIONS] TENANT GROUP DIRECTORY`

하나를 반드시 선택합니다　`--roster`, `--namespace`.

| 옵션 | 동작과 값 |
|---|---|
| `--roster ROSTER` | 승인된 구성원 명부 |
| `--namespace NAMESPACE` | Kubernetes 네임스페이스 |
| `--api API` | Kubernetes API 주소 |
| `--ca CA` | 신뢰할 CA 인증서 묶음 |
| `--key-env KEY_ENV` | 인증 정보가 담긴 환경 변수명. 비밀값 직접 입력 금지 |
| `--role-label ROLE_LABEL` | 역할을 나타내는 리소스 레이블 · 기본값 `dynamic-immunity.io/role` |
| `--discovery DISCOVERY` | 자동 서비스 탐색에 사용할 승인된 연결 규칙 |
| `--role VALUE` | `ROLE=CHANNEL:http\|tcp` · 역할 또는 역할과 채널의 연결 · **필수** · 반복 가능 |
| `--node NODE` | 현장 노드 ID · **필수** |
| `--zone ZONE` | 신뢰 구역 · **필수** |
| `--proxy-cert PROXY_CERT` | 프록시 인증서 신원 · **필수** |
| `--service-suffix SERVICE_SUFFIX` | 서비스 DNS 접미사 · **필수** |
| `--clients CLIENTS` | 허용할 클라이언트 정의 · **필수** |
| `--origin ORIGIN` | 승인한 서비스 주소 · **필수** |
| `--tls-dir TLS_DIR` | TLS 인증서와 키 전용 디렉터리 · **필수** |
| `--share-attempts` | 시도 기록을 가명 처리해 중앙에 전송 |

### `onboard mesh-check`

서비스에 요청을 보내지 않고 명부의 역할을 검사합니다.

`immunity onboard mesh-check INVENTORY`

### `onboard mesh-proxy`

검토한 서비스의 Envoy 리스너 설정을 만듭니다. 적용은 별도입니다.

`immunity onboard mesh-proxy --sha256 SHA256 --tls-dir TLS_DIR INVENTORY ROUTES OUTPUT`

| 옵션 | 동작과 값 |
|---|---|
| `--sha256 SHA256` | 독립 검토한 입력의 SHA-256 해시 · **필수** |
| `--tls-dir TLS_DIR` | TLS 인증서와 키 전용 디렉터리 · **필수** |

### `onboard haproxy-spec`

검토한 TCP 서비스 목록으로 계약을 출력합니다.

`immunity onboard haproxy-spec [OPTIONS] ROUTES`

| 옵션 | 동작과 값 |
|---|---|
| `--gate` | 독립 승인용 계약 준비 |

### `onboard haproxy-config`

비활성 mTLS 프런트엔드와 로컬 정책 연결 설정을 생성합니다.

`immunity onboard haproxy-config ROUTES DIRECTORY`

### `onboard haproxy-agent`

전용 Unix 소켓에서 HAProxy 연결 검사에 응답합니다.

`immunity onboard haproxy-agent --site-port SITE_PORT [OPTIONS] ROUTES DIRECTORY`

| 옵션 | 동작과 값 |
|---|---|
| `--site-port SITE_PORT` | 현장 정책 서비스 포트 · **필수** |
| `--site-key-env SITE_KEY_ENV` | 현장 인증용 환경 변수명 · 기본값 `DI_SITE_CLIENT` |

### `onboard pod-spec`

네임스페이스 범위의 등록 정보를 표준 출력으로 보냅니다.

`immunity onboard pod-spec [OPTIONS] TENANT SYSTEM NAMESPACE`

| 옵션 | 동작과 값 |
|---|---|
| `--gate` | 독립 승인용 계약 준비 |

### `onboard pod-config`

비활성 Kubernetes 웹훅 매니페스트를 생성합니다.

`immunity onboard pod-config --origin ORIGIN --server-ca SERVER_CA SPEC NAMESPACE`

| 옵션 | 동작과 값 |
|---|---|
| `--origin ORIGIN` | 승인한 서비스 주소 · **필수** |
| `--server-ca SERVER_CA` | 서버 인증용 CA · **필수** |

### `onboard pod-admission`

승인된 로컬 정책으로 인증한 Pod 요청을 검사합니다.

`immunity onboard pod-admission --port PORT --site-port SITE_PORT --cert CERT --key KEY --client-ca CLIENT_CA --client-cert CLIENT_CERT [OPTIONS] SPEC NAMESPACE`

| 옵션 | 동작과 값 |
|---|---|
| `--listen LISTEN` | 리스너 바인딩 주소 · 기본값 `127.0.0.1` |
| `--port PORT` | 리스너 또는 접속 대상 포트 · **필수** |
| `--site-port SITE_PORT` | 현장 정책 서비스 포트 · **필수** |
| `--site-key-env SITE_KEY_ENV` | 현장 인증용 환경 변수명 · 기본값 `DI_SITE_CLIENT` |
| `--cert CERT` | TLS 인증서 경로 · **필수** |
| `--key KEY` | TLS 개인 키 파일 경로 · **필수** |
| `--client-ca CLIENT_CA` | 클라이언트 인증용 CA · **필수** |
| `--client-cert CLIENT_CERT` | 클라이언트 인증서 신원 · **필수** |

## 가상 머신

[관련 안내](virtualization.ko.md) · [명령 목록으로](#immunity-onboard--제품-연동)

### `onboard libvirt-config`

QEMU 조회 명부 또는 작업을 거부할 수 있는 libvirt 정책을 준비합니다.

`immunity onboard libvirt-config [OPTIONS] TENANT GROUP DIRECTORY`

하나를 반드시 선택합니다　`--prefix`, `--all-domains`.

| 옵션 | 동작과 값 |
|---|---|
| `--prefix PREFIX` | 선택할 이름의 접두사 |
| `--all-domains` | 모든 로컬 QEMU 게스트 포함 |
| `--max-age MAX_AGE` | 최대 유효 기간(초) · 기본값 `60` |
| `--client-cert CLIENT_CERT` | 클라이언트 인증서 신원 |
| `--node NODE` | 현장 노드 ID |
| `--endpoint ENDPOINT` | 서비스 또는 수신기 주소 |
| `--channel CHANNEL` | 근거 수집 채널 |
| `--zone ZONE` | 신뢰 구역 |
| `--unix-group UNIX_GROUP` | 정책을 적용할 Unix 그룹 |
| `--permission PERMISSION` | 검사할 libvirt 권한 · 반복 가능 · `checkpoint`, `delete`, `migrate`, `open-device`, `open-graphics`, `reset`, `screenshot`, `send-input`, `snapshot`, `start`, `stop`, `suspend`, `write` |
| `--share-attempts` | 시도 기록을 가명 처리해 중앙에 전송 |
| `--signal SIGNAL` | 이 작업을 현장 판단 근거로 사용 · 반복 가능 · `checkpoint`, `delete`, `migrate`, `open-device`, `open-graphics`, `reset`, `screenshot`, `send-input`, `snapshot`, `start`, `stop`, `suspend`, `write` |

### `onboard libvirt-check`

게스트 상태를 바꾸지 않고 로컬 QEMU 명부를 읽습니다.

`immunity onboard libvirt-check INVENTORY`

## 원격 데스크톱

[관련 안내](guacamole.ko.md) · [명령 목록으로](#immunity-onboard--제품-연동)

### `onboard guacamole-config`

읽기 전용 JDBC 연결 목록과 선택형 접속 브로커를 준비합니다.

`immunity onboard guacamole-config --driver DRIVER --host HOST --catalog CATALOG --ca CA --username-env USERNAME_ENV --key-env KEY_ENV [OPTIONS] TENANT GROUP DIRECTORY`

| 옵션 | 동작과 값 |
|---|---|
| `--driver DRIVER` | DB 드라이버 · **필수** · `postgresql`, `mysql` |
| `--host HOST` | 데이터베이스 호스트 · **필수** |
| `--catalog CATALOG` | 카탈로그 ID · **필수** |
| `--ca CA` | 신뢰할 CA 인증서 묶음 · **필수** |
| `--username-env USERNAME_ENV` | 사용자 이름이 담긴 환경 변수명 · **필수** |
| `--key-env KEY_ENV` | 인증 정보가 담긴 환경 변수명. 비밀값 직접 입력 금지 · **필수** |
| `--port PORT` | 리스너 또는 접속 대상 포트 |
| `--max-age MAX_AGE` | 최대 유효 기간(초) · 기본값 `60` |
| `--dedicated-broker` | 원격 데스크톱 전용 접속 브로커 준비 |
| `--client-cert CLIENT_CERT` | 클라이언트 인증서 신원 |
| `--node NODE` | 현장 노드 ID |
| `--endpoint ENDPOINT` | 서비스 또는 수신기 주소 |
| `--tls-dir TLS_DIR` | TLS 인증서와 키 전용 디렉터리 |
| `--channel CHANNEL` | 근거 수집 채널 |
| `--zone ZONE` | 신뢰 구역 |
| `--share-sessions` | 중앙 수집기에 세션 정보 공유 |

### `onboard guacamole-check`

권한을 변경하지 않고 JDBC 목록을 검사합니다.

`immunity onboard guacamole-check INVENTORY`

### `onboard guacamole-build`

검토한 목록을 사용해 비활성 Guacamole 1.6.0 확장을 빌드합니다.

`immunity onboard guacamole-build --sha256 SHA256 INVENTORY WAR OUTPUT`

| 옵션 | 동작과 값 |
|---|---|
| `--sha256 SHA256` | 독립 검토한 입력의 SHA-256 해시 · **필수** |

## 백업과 복구

[관련 안내](recovery.ko.md) · [명령 목록으로](#immunity-onboard--제품-연동)

### `onboard restic-draft`

승인한 백업 저장소를 고정합니다.

`immunity onboard restic-draft --tag TAG [OPTIONS] TENANT GROUP SOURCE OUTPUT`

| 옵션 | 동작과 값 |
|---|---|
| `--tag TAG` | 백업 선택 태그 · **필수** |
| `--max-age MAX_AGE` | 최대 유효 기간(초) · 기본값 `86400` |

### `onboard restic-config`

등록된 서비스와 백업을 연결하고 검사 권한을 준비합니다.

`immunity onboard restic-config [OPTIONS] INVENTORY GRANTS OUTPUT`

| 옵션 | 동작과 값 |
|---|---|
| `--restore-site SITE COPY` | 복구 요청용 현장 설정 사본 준비 |
| `--directory DIRECTORY` | 디렉터리 경로 · 기본값 `quarantine` |
| `--exchange EXCHANGE` | 산출물 교환 경로 · 기본값 `exchange` |

---

[사용 설명서](README.ko.md) · [설치와 배포](deployment.md) · [보안 신고](../SECURITY.md)

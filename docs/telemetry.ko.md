# OpenTelemetry로 여러 시스템을 한 번에 연결하기

[English](telemetry.md) · [관리 목록에서 등록하기](managed-assets.ko.md) · [제품별 실행 전 검사](onboarding.ko.md) · [실험 조건](inventory-labs.md)

제품이 OpenTelemetry Collector로 이미 데이터를 보낸다면 승인한 파이프라인에 전송 대상 하나를 추가한다. 새 앱이 같은 경로로 기록을 보내면 다음 수신 주기에 등록된다. 앱별로 학습용 자료를 먼저 준비할 필요가 없다.

| 확인하려는 사실 | 필요한 연결 |
|---|---|
| 현재 어떤 서비스에서 로그·지표·추적이 오고 있는가 | `telemetry` 그룹과 인증된 발신자 |
| 하나만 끊겼는가, 최근 오류가 늘었는가 | 신호별 최신 시각, `required`와 `error_limit` |
| 승인한 방어 정책이 작업을 검사하는가 | 제품이 실제 호출하는 검사기와 별도 상태 확인 키 |
| 업무별 정상 동작을 학습해 새 정책을 배포할 수 있는가 | [검토한 예시와 역할별 검증·승인](onboarding.ko.md). 수신한 지표를 정상·사고 라벨로 사용하지 않는다 |

## 처음 시작하기

`immunity onboard`를 터미널에서 실행한다. 새 Collector는 2번, 기존 Collector는 3번이다. 비밀번호와 개인키를 입력하지 않는다. 아래는 같은 기능을 스크립트에서 사용하는 방법이다. 예시는 조직 내부 PKI에서 발급한 인증서가 있다는 전제다.

### 기존 Collector에 추가하기

다음 명령은 현재 파일을 바꾸지 않고 `private/routes` 아래에 새 설정을 준비한다. JSON은 기본 설치에서 읽는다. YAML을 읽거나 수신기로 OTLP/HTTP Protobuf를 직접 보낼 때는 가상 환경에서 저장소 루트의 `python -m pip install '.[telemetry]'`로 선택 의존성을 설치한다.

```bash
umask 077
immunity onboard telemetry-config office apps private/routes \
  --endpoint https://observer.example.invalid:9443 --listen 10.0.0.8 \
  --peer gateway.collectors.example.invalid \
  --attach /etc/otelcol/config.yaml --pipeline logs/apps --pipeline traces
immunity onboard telemetry-check private/routes --base /etc/otelcol/config.yaml
```

- 지정한 파이프라인의 기존 `exporters` 순서를 유지하고 끝에 `otlp_http/dynamic_immunity`를 넣는다. 모든 로그·지표·추적 파이프라인이 승인된 경우에만 `--all-pipelines`를 쓴다. 선택한 경로에서 기존 처리기를 통과한 **원본 데이터가 새 수신기에도 전송**된다. 발신 측의 민감 정보 제거 정책을 먼저 확인한다.
- 자동 생성기는 원본 설정의 토큰, 수신기 주소, 처리 규칙을 복사하지 않는다. 환경변수 확장이나 파일 포함을 평가하지 않는다. 명시적인 파이프라인과 내보내기 이름 배열이 있는 단일 설정을 사용한다. 중복 키, YAML 별칭, 병합 키나 동적인 내보내기 이름은 지원하지 않는다.
- `telemetry-check`는 원본과 생성한 파일의 해시가 그대로인지 확인한다. 원본이 바뀌면 새 경로에 다시 생성한다. `plan.json`은 함께 보호한다. 해시 대조로 인증서, 접속 가능 여부나 제품 권한을 검증할 수는 없다.

### 새 Collector 구성하기

```bash
immunity onboard telemetry-config office apps private/new \
  --endpoint https://127.0.0.1:9443 --peer node.collectors.example.invalid \
  --host workstation --nginx frontend=8080 --redis cache=6379 \
  --max-age 300 --member-limit 1024 --error-limit 10
immunity onboard telemetry-check private/new
```

`--host`는 이 장비의 CPU와 메모리, `--nginx`는 지정한 루프백 포트의 `/stub_status`, `--redis`는 지정한 루프백 TCP 포트의 지표를 10초마다 조회하는 설정을 만든다. 필요한 항목만 사용한다. 원격 관리나 별도 인증이 필요한 제품은 기존 Collector의 전용 수신기와 인증 설정을 활용한다. 이 세 종류의 지정 대상은 수신 전부터 명부에 올라가며, 한 번도 수신하지 못하면 `telemetry_gap`으로 표시한다.

생성된 Collector는 앱의 OTLP/gRPC와 OTLP/HTTP를 각각 `127.0.0.1:4317`과 `127.0.0.1:4318`에서 받는다. `--grpc-port`와 `--http-port`로 변경할 수 있다. 로컬 포트에 접근 가능한 프로세스가 기록을 제출할 수 있으므로 신뢰 구역이 다르면 별도의 인증된 수집 경로로 분리한다. 수신기의 `--listen` 기본값은 `127.0.0.1`이다. 원격 발신자가 있는 환경에서만 해당 내부 주소를 지정한다. 위 설정은 프로세스나 포트를 열지 않는다.

## 인증서 배치와 시작

| 실행 위치 | 생성 파일 | 운영자가 제공하는 파일 |
|---|---|---|
| 방어 도구 | `observer/inventory.json` | 같은 폴더에 `server.pem`, `server.key`, `client-ca.pem` |
| Collector | `collector/collector.yaml` | 같은 폴더에 `client.pem`, `client.key`, `server-ca.pem` |

두 개인키는 각자 실행하는 호스트에만 두고 소유자만 읽을 수 있게 한다. 서버 인증서는 `--endpoint`의 이름 또는 IP와 일치해야 한다. 클라이언트 인증서의 DNS SAN은 `--peer`와 같은 이름 하나여야 한다. 발신자 이름은 부모 도메인이 두 부분 이상이어야 한다. 기존 기업용 인증 체계를 사용한다. 여러 승인된 발신자는 운영자가 검토한 `source.peers`에 같은 전용 DNS 접미사 아래의 이름을 추가할 수 있다.

방어 도구를 전용 홈에서 실행한다. 아래는 기존 Collector 예시다. 새 구성은 `private/routes` 대신 `private/new`를 사용한다.

```bash
immunity --home private/observer-home onboard receive private/routes/observer/inventory.json --interval 10
# 별도 터미널
immunity --home private/observer-home onboard connections --history
```

기존 Collector의 작업 디렉터리를 유지한다. 먼저 배포 대상 파일을 검증한다. 다음 명령은 설정 검증만 수행한다.

```bash
export DI_TELEMETRY_DIR=/absolute/path/to/private/routes/collector
otelcol-contrib validate --config /etc/otelcol/config.yaml --config "$DI_TELEMETRY_DIR/collector.yaml"
```

배포가 승인되면 서비스 환경에도 같은 변수와 두 개의 `--config`를 같은 순서로 적용한다. [Collector 설정 병합](https://opentelemetry.io/docs/collector/configuration/)의 기본 배열 교체 동작을 기준으로 했다. 기존 내보내기가 그대로 수신하는지 확인한다. 배포 철회 시 추가한 두 번째 설정만 제외한다. 추가 전송 경로의 지연·대기열이 기존 파이프라인에 미치는 영향도 시범 환경에서 확인한다.

새 구성은 아래처럼 Collector 디렉터리에서 실행한다.

```bash
cd private/new/collector
otelcol-contrib validate --config collector.yaml
otelcol-contrib --config collector.yaml
```

수신기는 [OTLP/HTTP](https://opentelemetry.io/docs/specs/otlp/)의 `/v1/logs`, `/v1/metrics`, `/v1/traces`를 같은 HTTPS 포트에서 처리한다. JSON과 선택적 gzip을 지원한다. 선택 의존성을 설치하면 `application/x-protobuf`도 처리한다. gRPC를 쓰는 앱은 Collector를 경유한다. 작업 코드와 사용자 연결이 필요한 기존 [`otlp-http` 로그 수신 방식](ingress.ko.md)은 별도로 유지된다.

## 이름, 최신성, 오류 해석

발신자 인증서, 조직, 그룹, 환경, 네임스페이스와 [서비스 이름](https://opentelemetry.io/docs/specs/semconv/resource/service/)을 이용해 ID를 만든다. `--instances`를 켜면 모든 자원에 `service.instance.id`가 필요하다. 이름이 없거나 `unknown_service`이면 Kubernetes Deployment, StatefulSet, Pod UID, 호스트 ID, 호스트명, 인스턴스 ID 순서로 대체 식별자를 찾는다. 발신자 뒤의 자원명은 발신자의 주장이다. 권한을 부여하거나 다른 장비에 접속하는 데 사용하지 않는다.

```bash
immunity onboard telemetry-id office apps < resource.json
```

`resource.json`에는 `{"peer":"gateway.collectors.example.invalid","attributes":{"service.namespace":"finance","service.name":"orders"}}`처럼 식별에 사용하는 리소스 속성만 넣는다. 실제 수신기에 지정한 경우 여기에도 `--instances`를 붙인다. 생성한 ID는 가명이다. 수신 DB에는 로그 본문, SQL, 원본 이름, 추적 ID와 수치 대신 신호별 건수와 시각, 오류 건수, 키로 보호한 중복 확인값을 저장한다.

- `telemetry_logs`, `telemetry_metrics`, `telemetry_traces`는 최신 신호가 있는 자산 수다. 같은 자산이 셋 모두에 포함될 수 있다. `observing`은 자산 단위로 집계한다.
- 기본 최신성은 300초다. `--required logs --required traces`처럼 필요한 신호를 지정한다. 일부만 비면 `telemetry_gap`, 모두 오래되면 `stale`이다. `bindings`에서 특정 ID에만 `required`와 `max_age`를 지정할 수 있다. 계측이 없는 작업까지 자동으로 확인하지는 못한다.
- `--error-limit N`은 최근 60초에 [심각도 17 이상인 로그](https://opentelemetry.io/docs/specs/otel/logs/data-model/)와 상태가 ERROR인 스팬을 합쳐 N건 이상이면 `telemetry_errors`로 표시한다. 기본 0은 비활성이다. 같은 실패가 양쪽에 기록되면 두 건이다. 이는 사고 확정이나 차단 명령으로 사용되지 않는다. 상태 변화는 [알림 설정](../README.ko.md#알림과-승인)을 따른다.
- `--retire-after 86400`을 지정하면 하루 이상 새 관측이 없는 자동 등록 자산을 제외한다. `bindings`에 고정한 자산은 남긴다. 기본은 계속 보존이다. 명시한 기간은 300초와 `max_age`보다 길어야 한다.
- 요청당 리소스 묶음 512개, 관측 8,192건, JSON 2 MiB, Protobuf 512 KiB까지 처리한다. 원본 시각은 최근 300초 이내이고 최대 5초 앞설 수 있다. 다른 자원에 유효한 자료가 있으면 식별 불가 또는 잘못된 자원의 건수를 부분 거부 응답으로 돌려준다. 구조가 잘못되거나 전부 유효하지 않은 요청은 거부한다.
- 발신자별 최근 전송 4,096개까지, 그룹별 32,768개까지 요청 지문을 보관한다. 같은 신호와 같은 압축 해제 본문을 재전송하면 다시 집계하지 않는다. 다시 묶거나 인코딩을 바꾼 전송까지 중복 제거하지 않는다. 자산 수 상한은 그룹 기본 512개, 전체 4,096개다. 용량 초과 시 HTTP 429를 반환한다. `draining`은 대기 중인 요약이 있다는 뜻이다. 주소·신뢰 대상·인스턴스 구분 방식을 변경하기 전에 전송을 멈추고 대기열을 비운다.
- `--history`에는 최근 256회 조회와 최대 90일의 일별 합계가 있다. 수신기 중지·상태 만료 시 상세 수치는 과거 기록이다.

## 실제 검사 여부 대조하기

[제품 어댑터](onboarding.ko.md)를 검토·서명·배포한 경우에 사용한다. `spec.system`은 위 ID와 같고 일반 현장 설정은 `mode: gate` 계약과 별도 `monitor_env`를 사용해야 한다. 검사기에서 상태 조회 키를 활성화한 뒤 신뢰한 현장 파일만 지정한다.

```bash
immunity onboard telemetry-bind private/routes/observer/inventory.json private/routes/observer/checked.json \
  --site 9461=private/orders/site.json
```

여러 제품은 `--site`를 반복한다. 기존 파일을 유지하고 새 파일에 조직·자산·영역·계약 해시와 상태 조회 경로를 연결한다. 신뢰키와 작업 권한은 복사하지 않는다. 새 목록으로 수신기를 시작한다. `--require-gates`를 사용하면 관찰만 하는 자산이 포함된 경우에도 전체 통과가 되지 않는다.

상태 확인은 `127.0.0.1`의 지정 포트에서 요청마다 새 난수와 서명을 대조한다. 일반 배포 노드가 30초 안에 정상으로 확인되고 현재 버전의 실제 작업 검사가 5분 안에 있어야 `recent_gate_checks`로 센다. 대기 중이면 `awaiting_checks`, 검증할 수 없으면 `gate_unverified`다. [실험](../benchmarks/results/telemetry-lab.json)에서 Git 갱신과 삭제 두 건을 실제로 검사했고, 모니터를 중지한 뒤 검증 상태도 해제됐다. 다른 우회 경로나 모든 제품에 대한 검증을 뜻하지 않는다.

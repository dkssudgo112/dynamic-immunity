# 새 장비의 작업을 실행 전에 검사하기

[English](managed-gates.md) · [목록과 수집기](managed-assets.ko.md) · [현장 정책 서명·배포](enterprise.ko.md) · [실제 제품 실험](inventory-labs.md)

지점에 새 장비가 추가되면 관리 목록의 역할, 공용 감사 경로와 해당 장비의 인증서를 대조한다. 승인된 역할의 장비는 다음 수집 주기부터 별도 현장 등록 없이 작업 검사를 요청할 수 있다. 기존 제품에서 **인증·권한 확인을 마친 후, 작업을 실제로 수행하기 전**에 이 검사를 호출한다.

처음 한 번은 관리 목록, 신뢰할 감사 기록, 전용 인증서 발급 체계와 제품의 호출 지점을 구성해야 한다. 목록에 없는 장비에 자동 설치하거나 제품의 권한을 늘리는 기능은 없다. 이 경로를 적용한 작업은 현장 검사기가 응답하지 않을 때도 거부된다. 반드시 격리된 업무와 시범 노드부터 검증한다.

## 1. 세 역할을 분리한다

| 실행 주체 | 보유 정보와 책임 |
|---|---|
| 목록 수집기 | 승인된 관리 범위와 읽기 권한, 역할별 사용자·자산 가명 키와 전송 키. 증거 파일과 30초 동안 유효한 장비 목록을 작성한다 |
| 현장 검사기 | 정책 검증용 공개키, 해당 수신처의 키, 서버 인증서. 목록과 증거가 일치하는지 확인하고 작업별 검사 기록을 되돌려 보낸다 |
| 제품과 독립 센서 | 각자의 전용 클라이언트 인증서, 개인키, 서버 CA. 제품은 작업을 요청하고 별도 센서는 승인된 신호를 보고한다 |

목록과 현장의 저장소를 분리한다. 서명용 개인키는 검증·승인·발행·시범 증명 담당자에게만 둔다. 실험용 승인이나 임시 인증서를 운영 환경으로 가져오지 않는다.

## 2. 수집기와 현장 사이를 연결한다

[역할별 연결 안내](managed-assets.ko.md)에 따라 비공개 `managed.json`에 `branch` 그룹, `databases` 채널, `database` 영역을 설정했다고 가정한다. 이 예시의 장비 ID는 `db01`이다. 이벤트 키가 장비 ID와 정확히 일치해야 한다.

```bash
immunity onboard fleet-config managed.json guarded-collector.json \
  --site office=databases --guard office
```

출력에 표시되는 환경변수 이름마다 별도의 비밀값을 준비한다. 목록용 `DI_ROSTER_*`와 확인서용 `DI_RECEIPT_*`는 다른 키 및 서로와 구분한다. 각 키는 임의의 32바이트 이상을 사용한다. 중앙용 키는 현장에 배포하지 않는다. 현장의 `identity_env`와 수집기의 `DI_FLEET_IDENTITY`가 같은 조직 가명 키를 가리키는지 확인한다. 한 채널에서 검사 실적을 보고할 책임 현장은 하나만 지정한다.

`managed.json` 최상위에 `"forward":"guarded-collector.json"`을 지정한 뒤 실행한다.

```bash
immunity --home OBSERVER onboard connect managed.json --interval 10 --require-gates
```

처음에는 검사 이력이 없어 미확인으로 표시된다. `OBSERVER/connections` 아래에서 수집기가 `site-office.jsonl`과 `roster-office.json`을 쓰고 현장이 `checks-office.json`을 쓴다. 별도 호스트라면 전용 비공개 공유 경로나 안전한 전달 수단을 사용한다. 각 방향에 한 명의 쓰기 주체만 허용하고 다른 주체는 읽기 권한만 갖게 한다. 원자적인 파일 교체와 수신 순서를 보장한다. 감사 파일은 수신 확인 후 128 MiB 전에 순환한다.

수집기는 대상 목록에 증거 파일의 크기·해시, 조직·노드, 인증된 출처, 현재 장비의 역할·세대, 유효 기한과 일련번호를 묶어 서명한다. 현장에서는 이전 일련번호로 되돌아가는 입력을 거부한다. 전송 도중 새 목록과 로그가 일치하지 않으면 잠시 거부될 수 있다. 기본 수집 주기는 10초이며 서명 목록을 쓰는 주기는 30초 미만이어야 한다.

## 3. 현장 설정을 준비한다

기존 [현장 설정](enterprise.ko.md)에는 `node`와 `audience`가 모두 `office`여야 한다. 허용한 작업을 `targets`에 넣는다. SQLite 연결에는 `database.read`, `database.write`, `database.admin` 세 종류가 필요하다. 별도 서명된 정책과 회귀 점검 자료가 이 대상을 포함해야 한다. `probe_path`와 독립된 실제 서비스의 점검 파일 `health_path`를 준비한다. 자동 설치에는 `release_path`도 필요하다. 이 작업자 전용 설정에는 일반 `spool`을 중복 지정하지 않는다.

```bash
immunity onboard fleet-gate-config managed.json site.json office.json \
  --exchange OBSERVER/connections --cert server.pem --key server.key \
  --client-ca workload-ca.pem --dns-suffix admission.example.invalid --port 9443
immunity --home OFFICE control --config office.json fleet-serve
```

새 파일은 `site.json`과 같은 디렉터리에 만들고 인증서 경로도 이곳을 기준으로 해석한다. 위 설정은 기본 `127.0.0.1`에서 대기한다. 원격 장비의 연결이 필요하면 허가된 내부 인터페이스를 `--listen`에 지정하고 접근 제어를 적용한다. 배포 후 설정을 바꾸면 작업자를 재시작한다.

- 제품 인증서에는 DNS SAN이 하나만 있어야 한다. 예시는 `db01.branch.admission.example.invalid`이다. 장비 ID, 목록 그룹, 지정한 전용 접미사를 차례로 붙인다. 장비 ID는 소문자 DNS 형식으로 안정적으로 식별할 수 있어야 한다. 숫자 ID도 가능하다. 일반 사용자가 같은 이름의 인증서를 발급할 수 없는 전용 CA를 사용한다.
- 사용 중인 장비 ID를 재사용하지 않는다. 역할·생성 번호가 바뀌거나 최근 삭제 후 재등록되면 이전 기록과 확인서를 무효화한다. 새 배정 시점보다 먼저 발급된 인증서는 거부하므로 해당 시점 이후 유효한 인증서를 발급한다. 회수된 인증서의 폐기는 조직의 PKI에서도 처리한다.
- 센서가 필요하면 기존 `site.json`의 `sources`에 별도 출처를 둔다. 예컨대 `"edge":{"domain":"network","format":"json","zone":"network","key_env":"DI_SENSOR_EDGE","map":{"alert":"network.alert"}}`를 추가한다. `sensors.json`에는 `[{"cert":"sensor.pem","source":"edge","channels":["databases"]}]`를 넣고 설정 생성 시 `--sensors sensors.json`을 추가한다. 센서는 다른 영역과 구역에 있어야 하며 인증서 원문 해시로 고정된다. 신뢰하는 센서가 승인된 장비 ID를 보고해야 한다. 제품 인증서로 센서 행세를 할 수 없다.

## 4. 제품에서 검사한다

제품별 비공개 `client.json` 예시다. 클라이언트 개인키와 인증서는 이 파일의 디렉터리에 둔다.

```json
{
  "tenant": "office", "node": "office", "channel": "databases",
  "origin": "https://127.0.0.1:9443",
  "cert": "db01.pem", "key": "db01.key", "ca": "server-ca.pem"
}
```

```python
from pathlib import Path
from dynamic_immunity.control.managed_client import Client
from dynamic_immunity.control.service import read

path = Path("client.json").resolve()
guard = Client(path.parent, read(path))

# 인증과 제품 자체의 접근 확인을 완료한 서버 측 코드에서 사용한다.
if not guard.permits("database.export", actor=authenticated_id):
    raise PermissionError("현장 검사에서 내보내기를 허용하지 않았습니다")

# SQLite는 같은 연결에서 다음 명령을 실행할 때마다 다시 확인한다.
db = guard.database("records.db", authenticated_id)
```

내보내기에는 해당 역할·현장·활성 정책 모두 `database.export`를 허용해야 한다. 계정과 세션은 제품이 인증한 값으로 지정한다. 장비 ID는 제품의 요청 본문으로 정할 수 없다. 같은 회원의 같은 세션에 대해서만 제한할 작업이면 `session`도 전달한다. 기본값은 장비별 가명 분리다. 조직 전체에서 검증된 사용자 ID인 경우에만 수집 설정의 `link_actors`를 켠다. 세션은 계속 장비별로 분리한다.

```bash
immunity control --config client.json fleet-check < operation.json
immunity control --config sensor-client.json fleet-signal < observation.json
immunity --home OBSERVER onboard connections --history
```

작업 파일은 `{"target":"database.read","actor":"local-id"}` 형식이다. 검사 명령 종료 코드 0만 제품의 자체 인가를 계속할 수 있다는 뜻이다. 1은 정책 거부, 2는 자격·상태·통신 등 확인 실패다. 센서는 별도 인증서 설정을 사용하고 `{"member":"db01","record":{"event":"alert","actor":"local-id","time":현재_유닉스_초}}` 형태로 전송한다. 이 센서 입력은 현장에만 기록한다.

| 제품 통합 지점 | 고정된 서버 측 호출 | 검증 범위 |
|---|---|---|
| Git `pre-receive` | `immunity control --config client.json fleet-hook git-receive` | 실제 로컬 저장소. 신뢰한 인증 계층에서 `DI_GIT_ACTOR`를 설정한다. 표준 입력에 여러 참조가 들어오면 푸시 전체에 한 번 적용한다 |
| Gerrit `ref-update` | `immunity control --config client.json fleet-hook gerrit-review -- "$@"` | Gerrit 3.14.6 시험 서버에서 갱신·삭제 확인 |
| Jenkins 배포 전 단계 | `immunity control --config client.json fleet-hook jenkins-deploy` | Jenkins 2.580.3. 신뢰한 실행기에서 `DI_JENKINS_ACTOR`, `JOB_NAME`, `BUILD_NUMBER`, `DI_DEPLOY_ENV`, `DI_CHANGE_APPROVED`를 정한다. 승인 값이 `yes`일 때만 현장에 요청한다 |
| Linux 파일 열기 | `immunity control --config client.json fleet-hook linux-open -- FILE --tier restricted --trusted-uid UID` | 별도 fanotify 권한과 단일 파일 지정이 필요하다. 현재 새 TLS 경로의 실커널 통합은 검증하지 않았다 |

훅은 제품 관리자가 고정한 실행 경로와 읽기 전용 설정을 사용한다. 소스 저장소, 일반 빌드 변수 또는 외부 요청이 행위자, 승인 값이나 실행 파일을 지정하게 두지 않는다. 기존 권한·승인 체계는 유지한다. 복구용 독립 서명과 불변 백업 정책을 이 범용 경로로 대체할 수 없다.

## 5. 운영 시작과 장애 대응

`--require-gates`는 **이번 수집 직전에 발급한 목록**과 일치하는 확인서, 정상 정책 버전, 해당 장비와 최근 5분 안의 실제 검사 기록을 요구한다. `systems[].gate.targets`에서 어떤 작업이 검사됐는지 본다. 확인서 한 건으로 제품의 다른 작업이나 우회 경로까지 보호된다고 집계하지 않는다. 검사 요청의 결과와 실제 업무 결과는 별개이므로 제품 로그와 대조한다.

서비스 이상, 시범 상태, 목록 만료, 서명 불일치, 증거 처리 한도 초과, 통신 실패 시 요청을 거부한다. 연결되는 제품의 정상 업무도 중단될 수 있다. 장애 시에는 신규 전환을 중지하고 시간 동기화, 파일 전달 순서·해시, 인증서 유효성, `control status`와 `control history`를 확인한다. 승인된 정상 설정과 증거 전달을 복구하고 현장 점검을 다시 통과한 뒤 시험 요청으로 확인한다. 정책 철회는 [기존 현장 절차](enterprise.ko.md)를 따른다. 수집기 상태를 잃었을 때 이전 서명 목록을 재사용하지 않는다.

## 6. 웹 서비스를 열기 전 학습

현장 인증서 검사와 별도로 HTTP 프록시와 인가 서버에는 시작 전 준비 옵션이 있다. 기존 `learning.contracts`의 정상·제한 사례를 로컬에서 재생한다. 한 업무마다 결과별로 서로 다른 3~40개 예시가 필요하다. 새 설치의 관찰 기본값은 86,400초다. `--wait`와 `--prepare`는 기다릴 시간의 한도이며 관찰 기간을 줄이지 않는다.

```bash
immunity --home WEB prepare --wait 120
immunity --home WEB prepare --check-only
immunity --home WEB proxy --upstream http://127.0.0.1:8080 --listen 127.0.0.1:8443 --prepare 120
immunity --home WEB authz --listen 127.0.0.1:9191 --prepare 120
```

두 실행 명령 중 사용할 경로를 선택한다. `prepare --surface agent`는 에이전트 예시를 재생하며 도구를 실행하지 않는다. 준비 작업은 기존 로컬 학습기와 최대 여섯 번의 탐색을 사용한다. 두 개 이상의 모델 제공자가 연결되면 추가 검토가 필요한 후보를 자동 승격하지 않는다. `review_required`일 때는 운영하던 검토 절차로 처리한다. 정상 사례가 하나라도 거부되거나 제한 사례가 통과하면 새 리스너는 열리지 않는다. 본문을 볼 수 없는 `authz`는 본문이 필요한 예시로 준비 완료를 판정하지 않는다.

[두 개의 임시 프록시 비교](../benchmarks/results/prepare-lab.json)에서 같은 두 업무 예시를 사용했다. 서비스 시작 전 75초의 관찰을 포함해 준비한 경우 정상 16건을 허용하고 제한 12건을 모두 거부했다. 관찰 중 바로 연 경우 12건이 모두 백엔드에 도달했다. 같은 업무의 합성 사례를 이용한 최초 요청 시험이다. 운영 전에는 별도 업무 표본과 실제 사용 중인 프록시를 함께 검증한다.

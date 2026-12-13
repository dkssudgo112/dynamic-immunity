# 접속 중인 사용자 세션을 찾아 한 건씩 조치하기

[English](sessions.md) · [자산 목록](catalogs.ko.md) · [정책 학습과 서명](enterprise.ko.md) · [실험 결과](../benchmarks/results/session-lab.json)

운영자가 관리 범위를 한 번 지정하면 새 로그인도 다음 조회에 잡힌다. 같은 사람이 PC 두 대에서 로그인했다면 두 세션을 따로 검토한다. 학습한 정책이 위험 신호를 연결해도 운영자의 **해당 세션 승인**이 있어야 현장 작업자가 제품에 요청을 보낸다. 조치 전후에 제품을 다시 조회한다.

| 연결 종류 | 자동 조회 범위 | 승인하면 수행하는 작업 | 검증 범위 |
|---|---|---|---|
| `keycloak` | 한 렐름에서 접두사가 일치하는 활성 클라이언트와 고유 로그인 | [해당 SSO 세션 삭제](https://www.keycloak.org/docs-api/latest/rest-api/index.html). 같은 로그인에 묶인 앱 모두가 대상이다. 범위 밖 앱이 하나라도 있으면 보류한다 | 로컬 Keycloak 26.8.2에서 실제 로그인 세 건과 토큰 인트로스펙션 확인 |
| `azure-sessions` | 허가된 Azure Virtual Desktop [호스트 풀의 사용자 세션](https://learn.microsoft.com/en-us/rest/api/desktopvirtualization/user-sessions/list-by-host-pool?view=rest-desktopvirtualization-2024-04-03) | [해당 세션 연결 끊기](https://learn.microsoft.com/en-us/rest/api/desktopvirtualization/user-sessions/disconnect?view=rest-desktopvirtualization-2024-04-03). 로그오프나 계정 정지 기능은 없다 | 공식 API 형식에 맞춘 응답 시험. 실제 Azure 테넌트 미검증 |
| `app-iam`, `app-pam`, `app-vdi` | 서비스가 관리 API에 제공하는 한 앱의 세션 | 앱이 현재 소유자·참조값·시작 시각을 한 트랜잭션에서 확인하고 해당 세션을 끊는다 | 예제 앱의 SQLite 세션과 실제 HTTP 요청 확인. 상용 PAM이나 VDI 제품은 각 제품에 연결해야 한다 |

## 1. 조회 전용으로 시작하기

개인 설정 폴더에 `inventory.json`을 만든다. 아래에서 승인받은 제품 항목만 남긴다. URL은 기본 주소만 사용하고, 사설 CA는 `source.ca`에 목록 파일 기준 상대 경로로 둔다. HTTPS를 사용한다. 실험용 `127.0.0.1`에서만 HTTP도 허용한다. 저장소에 실제 관리 주소, 원본 사용자, 키를 올리지 않는다.

```json
{
  "tenant": "office",
  "catalogs": [
    {
      "id": "sso", "kind": "keycloak", "realm": "staff", "client_prefix": "office-",
      "source": {"origin": "https://id.example.invalid", "client_id": "session-reader", "secret_env": "DI_PRODUCT_READER"}
    },
    {
      "id": "desktops", "kind": "azure-sessions", "subscription": "11111111-1111-1111-1111-111111111111",
      "resource_group": "work", "pool": "remote",
      "source": {"origin": "https://management.azure.com", "key_env": "DI_PRODUCT_AVD_READ"}
    },
    {
      "id": "privileged", "kind": "app-pam", "application": "console",
      "source": {"origin": "https://console.example.invalid", "key_env": "DI_PRODUCT_CONSOLE_READ"}
    }
  ]
}
```

```bash
immunity --home OBSERVER onboard connect inventory.json
immunity --home OBSERVER onboard connections --history
```

`catalogs[].session_count`는 조회한 세션 수다. 연결이 끊긴 기록도 포함할 수 있다. Keycloak은 앱별 활성 세션 수를, 사내 앱은 앱 하나의 활성 세션 수를 기록한다. 데스크톱은 호스트·슬롯·시작 시각 조합으로 식별한다. `azure-vdi`는 별도의 호스트 상태 조회다. `connect`만 실행하면 사용자별 위험 신호나 조치 요청은 생기지 않는다.

제품 키는 전용 `DI_PRODUCT_*` 환경변수로 주입한다. 공백 없는 출력 가능 ASCII 32바이트 이상을 사용한다. `key_env`는 접근 토큰이고 `secret_env`는 Keycloak 서비스 계정의 클라이언트 비밀값이다. Keycloak 실험은 조회 계정에 `view-clients`, `view-users`를 부여하고 관리 API 대상 범위를 설정했다. 서버 설정에 따라 `"scope":"kc-admin-api"`를 추가한다. 쓰기 계정은 나중에 분리한다. Azure 토큰 등 외부 발급 토큰은 만료 전 갱신해 작업자에 다시 공급한다. 앱 목록 128개, 그룹당 세션 4,096개, 응답당 2 MiB를 넘길 때는 관리 범위를 나눈다.

## 2. 현장 설정과 정책 학습 연결하기

[현장 노드 설정](enterprise.ko.md)을 준비한다. 예시는 `site.json`에 기존 신뢰 키, 노드와 조직, `identity_env`, 허용 대상 `iam.session`, `pam.session`, `vdi.session`, 별도 위험 신호 수집기와 회귀 점검을 준비한 경우다. `--zone`에는 해당 관리 시스템이 실제로 속한 신뢰 구역을 쓴다. 다른 구역이라면 그룹별 설정을 구분한다.

```bash
immunity onboard session-config inventory.json site.json site-sessions.json --zone identity
immunity --home SITE control --config site-sessions.json sessions
```

명령은 현장 파일 옆에 **새 파일**을 만든다. 기존 파일과 권한 범위를 유지한다. 같은 조직의 세션 항목만 복사하고 모든 항목은 `observe`로 시작한다. `--zone`을 생략하면 조회용 설정만 만든다. 지정하면 출처마다 새 서명 키의 환경변수 이름을 출력한다. 키는 운영자가 발급해 신원 키와 다른 수집기의 서명 키에서 분리한다. 사설 CA를 지정했다면 현장 파일과 목록을 같은 폴더에 둔다.

- `observe`는 세션 수와 활성 수를 표시한다.
- `evidence`는 새 설정의 해당 항목에서 직접 선택한다. `iam.active`, `pam.active`, `vdi.active` 중 해당 사실을 가명화하고 현장용으로 서명한다. 이미 설치된 정책에 따라 현장 제한이 생길 수 있다. 제품 세션 변경 권한은 없다.
- `approval`은 아래 3단계 조건이 충족돼야만 한 세션을 변경한다. 이 모드에만 `writer`를 붙인다.

두 출처가 같은 사용자를 가리키는지 검증한다. Keycloak은 사용자 ID, Azure는 소문자 객체 ID, 사내 앱은 관리자가 정한 안정적인 주체 ID를 쓴다. 다른 수집기의 값이 다르면 승인된 `sources.<출처>.aliases.actor`로 연결한다. 이름이 비슷하다는 이유로 계정을 합치지 않는다. 한 사람의 여러 세션에 같은 위험 신호가 연결될 수 있으므로 각 요청의 시작 시각과 앱을 따로 확인한다.

중앙 학습에는 별도 수집기 파일을 쓴다. `audience`를 `central`로 지정하고 `node`를 제외한다. 같은 `tenant`, 해당 `targets`, `identity_env`, `sources`와 `session_response.directories`를 둔다. 모든 항목에 `mode: evidence`만 허용하며 쓰기 계정을 넣지 않는다. 중앙 수신기와는 중앙 전용 서명 키를 공유한다. 중앙에는 제품 키가 필요 없다.

```bash
set -o pipefail
immunity control --config collector.json session-collect sso |
  immunity --home CENTRAL control --config central.json session-ingest sso
immunity --home CENTRAL control --config central.json tick
immunity --home CENTRAL control --config central.json cases
```

한 번에 최대 4,096건을 받아 서명 오류가 하나라도 있으면 전체 저장을 취소한다. 빈 목록도 허용하므로 셸에서 `set -o pipefail`을 켜고 수집기 종료 상태를 확인한다. 중앙에서 검토한 정상·사건 라벨을 학습에 사용한다. 예컨대 `iam.active`와 별도 구역에서 받은 `web.anomaly` 조합을 독립 검증하고 배포할 수 있다. 여러 종류의 활성 신호만으로는 사건이나 제한을 만들지 않는다. 30초 단위로 갱신하는 세션 정보는 위험 신호의 유효 기한을 늘리지 않는다.

## 3. 한 건만 승인하기

현장 파일의 해당 항목에서 `mode`를 `approval`로 바꾸고, 같은 항목에 `"writer":{"client_id":"session-responder","secret_env":"DI_PRODUCT_RESPONDER"}` 또는 `"writer":{"key_env":"DI_PRODUCT_AVD_WRITE"}`를 넣는다. 조회용과 다른 계정을 사용한다. 별도 URL은 지정할 수 없다. Keycloak 실험은 쓰기 계정에 `manage-users`를 부여했다. 이 권한이 넓으므로 운영에서는 대상 범위와 권한을 따로 심사한다. 시범 노드에는 쓰기 설정을 두지 않는다.

독립 검증, 배포 승인, 서명, 시범 점검을 통과한 정책을 설치한다. 서비스 점검 파일을 사용하는 경우 실제 제품의 가용성을 별도 프로세스에서 측정한다. 현장과 세션 작업자를 같은 전용 홈에서 각각 실행한다.

```bash
immunity --home SITE control --config site-sessions.json serve
# 다른 터미널에서 실행
immunity --home SITE control --config site-sessions.json sessions --interval 5
```

담당자는 [채널 설정](channels.md)에 따라 Slack, Discord, Telegram 또는 로컬에서 검토한다. 일반 웹훅은 알림 전용이다. 아래 `identity.json`은 현장에만 두는 검토 자료다. `{"actor":"제품의 사용자 ID","session":"제품의 세션 참조값","application":"앱 이름"}` 형식이며 Azure는 `host`에 호스트 이름을 넣는다. Azure의 `application`은 `Desktop` 또는 `RemoteApp`이다. 기본 대조에는 `actor`만 필수지만 승인 전 세션까지 대조한다. CLI의 담당자 이름은 감사용이므로 현장 홈과 명령 실행 권한은 별도로 통제한다.

```bash
immunity --home SITE approvals
immunity --home SITE control --config site-sessions.json session-review ID --match-actor < identity.json
immunity --home SITE approvals approve ID --by REVIEWER
immunity --home SITE control --config site-sessions.json session-status
```

`matches`가 참이어도 실제 소유자·영향 범위·업무 상황을 검토한다. 거절은 `approvals deny ID --by REVIEWER`다. 대기 요청은 기본 8건, 시간당 시도는 2건이며 `session_response.max_pending`과 `max_per_hour`로 조정한다. 기본 설정은 끝나지 않은 요청을 한 세션에 하나만 둔다. 승인은 제한 만료 또는 최대 120초까지 유효하다. 최근 30초의 정상 점검, 정책 버전, 근거, 동일한 세션과 앱 목록을 쓰기 직전 다시 확인한다. 설정을 바꾸면 작업자를 재시작한다.

- `verified`는 제품에서 해당 로그인 부재 또는 같은 데스크톱·앱 세션의 연결 해제를 확인한 상태다. 종료된 로그인이 제한 만료 뒤에 복원되지는 않는다. 이미 발급된 토큰을 앱이 오프라인에서 검사하는 경우 앱 자체의 만료와 폐기 정책도 확인한다.
- `changed`, `cancelled`, `declined`, `expired`는 기존 요청으로 다시 실행할 수 없다. `outside_scope`는 앱 범위를 확인하라는 뜻이다.
- `unconfirmed`는 응답 유실, 읽기 실패 또는 실행 중 재시작으로 결과를 단정할 수 없는 상태다. 같은 세션을 자동 재시도하지 않는다. `immunity --home SITE control --config site-sessions.json session-reconcile ID < identity.json`으로 원래 계정과 세션을 대조해 **조회만** 한다. Azure에는 `host`도 필요하다. `reconciled`는 나중에 종료 상태를 확인했다는 뜻이다. 최초 요청이 원인이었다고 추정하지 않는다. 원본 승인 기록이 보관 중일 때 확인한다.

제품 API가 조건부 변경을 지원하지 않으면 마지막 조회와 실제 변경 사이의 경합을 완전히 없앨 수 없다. 특히 데스크톱 슬롯을 빠르게 재사용하는 환경은 운영 전 시험을 거치고 조건부 제어가 필수라면 관찰 단계에 둔다.

## 4. 사내 앱의 관리 API 연결하기

[WSGI 구현](../src/dynamic_immunity/control/session_api.py)은 기존 사내 HTTPS 관리 경로에 탑재한다. `snapshot()`은 그 앱의 전체 세션에서 `ref`, `actor`, `started`, `state`만 반환한다. 참조값은 재사용하지 않는 16~128자의 영문·숫자·밑줄·하이픈 조합이다. 쿠키나 접속 토큰을 사용하지 않는다. 시작 시각은 시간대가 포함된 ISO 8601 형식이며 상태는 `active` 또는 `disconnected`다.

```python
from dynamic_immunity.control.session_api import SessionAPI

management = SessionAPI("app-pam", "console", "DI_PRODUCT_CONSOLE_READ", snapshot,
                        writer_env="DI_PRODUCT_CONSOLE_WRITE",
                        disconnect_if_current=disconnect_if_current)
```

`GET /v1/immunity/pam/console/sessions`는 조회 키만 받는다. `POST /v1/immunity/pam/console/disconnect`는 별도 쓰기 키와 특정 레코드의 `If-Match`가 필요하다. 앱은 콜백에서 네 필드를 모두 비교하는 조건부 갱신을 한 트랜잭션으로 실행하고 한 건을 변경했을 때만 `True`를 반환한다. 일반 접속 처리도 이 상태를 매번 확인해야 한다. 확인이 끝날 때까지 연결 해제 기록을 유지한다. 조회만 필요하면 두 쓰기 인수를 모두 생략한다.

[실행 가능한 예제](../scripts/session_lab.py)는 `PYTHONPATH=src python scripts/session_lab.py`로 재현한다. OpenSSH가 필요하다. Java 21과 검증한 Keycloak 26.8.2 배포 폴더가 있으면 마지막에 폴더 경로를 붙인다. 실험은 임시 데이터와 합성 위험 신호·승인·관찰 시간을 사용한다.

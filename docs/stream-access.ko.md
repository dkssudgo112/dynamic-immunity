# 기존 업무 클라이언트의 접속 경로를 자동으로 관리하기

[English](stream-access.md) · [명부 선택](managed-assets.ko.md) · [현장 정책과 서명](managed-gates.ko.md) · [HTTP 요청 검사](mesh.ko.md)

`immunity onboard`의 **13번**은 현장 서버에서 TCP 연결을 허용하고 접속 중에도 권한을 확인한다. [MySQL의 서버 인사](https://dev.mysql.com/doc/dev/mysql-server/latest/page_protocol_connection_phase.html)처럼 서버가 먼저 데이터를 보내는 업무에도 쓸 수 있다. 승인한 인증서마다 에이전트 하나를 실행하면 관리 명부가 바뀔 때 해당 계정이 쓸 수 있는 로컬 소켓도 바뀐다. 기존 애플리케이션은 이 소켓으로 접속하고 자체 계정으로 로그인한다.

```mermaid
flowchart LR
    D["Kubernetes · NetBox · ServiceNow<br/>Ansible · CSV · JSON"] --> O["읽기 전용 수집기"]
    O -->|"서명 명부와 세대"| G["현장 서버<br/>fleet-serve"]
    S["독립 센서"] -->|"서명된 정책으로 판정"| G
    G -->|"인증서별 목록"| A["계정 전용 에이전트<br/>stream-agent"]
    U["기존 업무 앱"] -->|"비공개 소켓"| A
    A <-->|"상호 TLS · 대상 세대 확인"| G
    G <-->|"전용 소켓 또는 상호 TLS"| B["DB · 캐시 · 내부 서비스"]
    G -->|"서명한 검사 기록"| O
    O -. "선택한 가명 표본" .-> R["중앙 연구와 검토"]
```

## 1. 연결 범위 정하기

- 담당자가 신뢰할 관리 명부, 서비스 이름과 역할을 변경할 수 있는 계정, 전용 CA와 내부 경로를 정한다. 서비스 이름은 소문자 DNS 라벨 하나다. `di-directory`는 목록 조회에 예약되어 있다. 재사용하는 이름에는 생성 ID를 포함한다.
- 애플리케이션의 접근 경로를 전환하기 전에 직접 접속과 방화벽 범위를 점검한다. 이 검사기는 자신을 통과한 연결만 제어한다. SQL 문장이나 제품의 사용자 권한은 제품에서 계속 검증한다. 세부 작업은 [앱 검사](databases.ko.md)와 [계정별 뷰](database-views.ko.md)를 참고한다.
- **소켓에 접속만 하면 권한을 얻는 구성을 중계하면 안 된다.** PostgreSQL의 [trust 인증](https://www.postgresql.org/docs/current/auth-trust.html), 운영체제 계정에 의존하는 peer 인증, MySQL의 소켓 사용자 인증을 확인한다. 백엔드에서 중계 프로세스의 로컬 계정을 보게 된다. 시험에서는 전용 계정에 조회 권한만 부여하고 PostgreSQL에 [SCRAM 인증](https://www.postgresql.org/docs/current/auth-password.html)을 설정했다.
- 다음 파일과 명령은 시범 환경용이다. 초안 생성과 목록 조회는 서비스에 접속하거나 인증서를 발급하지 않는다. 처음에는 실제 자산 이름과 인증서를 공개 저장소 밖의 비공개 폴더에 둔다.

`roster.json`에 목록의 열을 지정한다.

```json
{"kind":"records","file":"items.csv","key":"/id","role":"/role","incarnation":"/created"}
```

`items.csv`는 다음과 같다.

```csv
id,role,created
ledger,reports,20261201
billing,orders,20261202
cache,cache-tier,20261203
```

`plan.json`에는 현장 리스너와 역할별 목적지를 둔다. 업무 앱의 IP 주소나 URL을 명부에서 가져오지 않는다.

```json
{
  "listen": "127.0.0.1",
  "port": 8443,
  "clients": {
    "sales": "staff.example.invalid",
    "records": "staff.example.invalid",
    "caches": "staff.example.invalid"
  },
  "channels": {
    "sales": {"socket_dir": "/run/db-gateway"},
    "records": {"postgres_dir": "/run/postgres-services", "port": 5432},
    "caches": {"suffix": "cache.internal.example.invalid", "port": 6380, "loopback": false}
  }
}
```

| 명부의 ID | 현장 서버가 접속하는 곳 | 동기화한 업무 앱의 경로 |
|---|---|---|
| `billing` | `/run/db-gateway/billing.sock` | `$SOCKETS/billing.sock` |
| `ledger` | `/run/postgres-services/ledger/.s.PGSQL.5432` | 호스트 `$SOCKETS/ledger`와 포트 `5432` |
| `cache` | `cache.cache.internal.example.invalid:6380` | `$SOCKETS/cache.sock` |

전용 소켓 폴더는 임의 사용자가 쓸 수 없어야 한다. 심볼릭 링크와 그룹·기타 사용자 쓰기 권한을 거부한다. 원격 서비스는 별도 상호 TLS를 사용한다. 백엔드 인증서에는 서비스별 정확한 DNS SAN이 필요하다. `loopback: true`도 서버 이름을 확인한다. `clients`는 허용한 DNS 접미사 앞에 라벨 한 개 또는 지정한 SPIFFE URI 접두사 아래 워크로드 ID 한 개를 허용한다.

Redis나 SQL 트래픽을 검사하려면 프로필을 생성하기 전에 [채널별 계획과 권한](stream-commands.ko.md)을 함께 검토한다.

## 2. 승인한 기기에만 목록 제공하기

```bash
immunity onboard stream-config office branch bundle \
  --roster roster.json --node office --zone ingress \
  --role orders=sales --role reports=records --role cache-tier=caches \
  --plan plan.json --service-suffix apps.example.invalid \
  --reader east.pem=sales,records,caches --reader west.pem=sales --reader worker.pem=caches
cp items.csv bundle/
immunity onboard stream-check bundle/inventory.json
```

첫 인자는 조직 ID다. `--reader`에는 기기별 **공개 인증서**를 전달한다. 인증서 지문과 허용 채널을 고정한다. 발급받은 클라이언트 인증서의 SAN도 `clients`와 일치해야 한다. 위 예시에서 동쪽 계정은 세 업무, 서쪽 계정은 주문 업무 한 개, 작업자는 캐시 한 개를 받는다. 인증서를 교체할 때 목록과 프로필을 재검토하고 현장 설정을 갱신한다.

- 이 옵션을 사용하면 명부의 실제 서비스 이름이 해당 현장의 서명 파일에 포함되며 승인된 기기에 역할별로 전달된다. 관측 저장소와 설정, 전송 경로를 보호한다. 자동 등록은 모든 채널에 인증서가 하나 이상 배정되어야 한다.
- `--reader`를 전부 생략하면 이름 공개와 목록 동기화가 꺼진다. 이때는 채널의 인증서 SAN 범위에 있는 사용자에게 직접 접속을 허용하므로 전용 CA와 접미사를 좁게 정한다. 정적 클라이언트에는 `stream-profile`과 `stream-socket`을 사용할 수 있다.
- [NetBox·ServiceNow·Ansible](managed-assets.ko.md)은 해당 명부 객체를 `--roster`에 넣는다. Kubernetes는 `--roster` 대신 `--namespace managed --api https://kube.example.invalid:6443 --ca cluster-ca.pem --key-env DI_PRODUCT_KUBE`로 읽기 범위를 지정한다. 서비스 목록 조회 권한과 관리자가 지정한 역할 라벨이 필요하다. 참조한 명부 파일과 CA는 생성된 폴더에 둔다.
- 중앙 공유는 별도 옵션 `--share-attempts`를 켰을 때만 동작한다. 서비스와 인증 주체별 30초 구간당 최대 한 번 접근 신호를 보낸다. 장기 접속을 재검사할 때 새로운 접속 건수나 중앙 학습 표본을 추가하지 않는다.

## 3. 수집기와 현장 서버 시작하기

출력의 환경변수 이름에 맞춰 [서로 다른 서명 키와 독립 승인 절차](managed-gates.ko.md)를 준비한다. 현장 정책에는 `service.access`가 필요하다. `site.json`은 검증과 서명, 시범 적용을 마친 정책을 사용하는 현장 설정이다. `probe_path`를 통해 주기적으로 정상 업무를 확인하고 `health_path`를 쓰면 서비스의 실제 상태도 갱신한다. 독립 센서는 별도 인증서, 출처와 신뢰 구역을 사용한다. 센서가 보고하는 주체는 접속자 인증서의 SAN과 정확히 일치해야 한다.

```bash
immunity --home OBSERVER onboard connect bundle/inventory.json --interval 10 --require-gates
```

다른 터미널에서 현장 설정 파일 옆에 `stream-branch/`를 준비한다.

| 인증서 및 키 | 역할 |
|---|---|
| `gateway.pem`, `gateway.key`, `clients-ca.pem` | 서비스와 목록 조회용 `*.apps.example.invalid` 서버 인증서, 개인키와 전용 클라이언트 CA |
| `upstream.pem`, `upstream.key`, `upstream-ca.pem` | 원격 백엔드용 전용 클라이언트 인증서, 개인키와 서버 CA. 소켓만 사용하는 경우 생략 |

개인키는 소유자만 읽을 수 있도록 둔다. 현장 HTTPS 검사 포트와 세션 포트는 서로 달라야 한다. 아래 명령은 기존 현장 설정을 보존하고 `office.json`을 따로 만든다.

```bash
immunity onboard fleet-gate-config bundle/inventory.json site.json office.json \
  --exchange OBSERVER/connections --cert server.pem --key server.key \
  --client-ca workload-ca.pem --dns-suffix admission.example.invalid \
  --port 9443 --sensors sensors.json
immunity --home OFFICE control --config office.json fleet-serve
```

## 4. 기존 클라이언트에 한 번 연결하기

`stream-config`가 출력한 `digest`를 검토해 `REVIEWED_CONFIG`로 지정한다. 아래는 같은 호스트 시험이므로 `--loopback`을 사용한다. 원격 배포에서는 이 옵션을 빼고 `di-directory.apps.example.invalid`와 각 서비스 이름이 동일한 승인된 현장 주소로 연결되도록 사설 DNS를 구성한다. 리스너도 지정한 내부 인터페이스로 바꾼다.

```bash
immunity onboard stream-agent-profile bundle/inventory.json east.pem east.json \
  --sha256 "$REVIEWED_CONFIG" --loopback
```

해당 계정에 `east.json`과 검토한 출력 해시 `REVIEWED_PROFILE`을 전달한다. 클라이언트의 `tls/`에는 `client.pem`, `client.key`, `gateway-ca.pem`을 둔다. 명부 API 키와 현장 정책 서명 키는 전달하지 않는다.

```bash
umask 077
mkdir -m 700 app-sockets
export SOCKETS="$PWD/app-sockets"
immunity onboard stream-agent east.json "$SOCKETS" \
  --tls-dir tls --sha256 "$REVIEWED_PROFILE" --interval 5
```

기존 클라이언트를 표의 소켓으로 연결한다. 한 로컬 계정당 별도 폴더와 프로세스가 필요하다. 목록은 1∼10초마다 갱신된다. 에이전트는 같은 이름의 새 서비스를 이전 세대와 구분한다. 목록 확인에 실패하면 자신의 소켓을 닫고 복구 후 다시 만든다. 종료는 Ctrl+C를 사용한다. 강제 종료 후 남은 소켓과 경로 충돌은 운영자가 소유자와 사용 여부를 확인해야 한다. 기존 파일을 덮어쓰지 않는다.

## 5. 운영 확인과 복구

```bash
immunity --home OBSERVER onboard connections --history
```

| 지표 | 확인한 사실 |
|---|---|
| `stream_listed` | 명부에서 역할이 연결된 서비스 수 |
| `stream_checked` | 최근 현장 접근 검사 기록이 있는 서비스 수. 거부도 포함 |
| `stream_opened`, `stream_backend_errors` | 최근 실제 백엔드 연결 또는 유지가 확인된 서비스 수와 마지막 연결에 실패한 서비스 수. 제품 로그인과 쿼리 성공은 별도 확인 |
| `guards[].streams` | 서명 시각의 열린 연결 수와 현장 프로세스 누적 접속·재검사·철회·만료 횟수. 재시작 시 누적값 초기화 |
| `stream_emitted`, `stream_pending`, `stream_delivery_errors` | 중앙으로 보낸 접근 표본과 대기·오류 수 |

독립 센서의 신호로 서명 정책이 특정 주체를 거부하면 해당 세션을 즉시 철회 대상으로 표시한다. 일반 재검사는 약 1초 주기이며 개별 허가는 최대 3초다. 서명 명부는 최대 30초간 유효하다. 명부에서의 변경은 수집과 발행 시간을 거쳐 반영된다. 현장 상태 만료, 잘못된 서명, 세대 교체와 정책 변경은 연결을 끊을 수 있다. 이미 전송된 데이터와 완료된 작업은 회수할 수 없다. 재시도할 때 중복 실행에 유의한다.

처음에는 격리된 업무에서 정상 접속, 기존 제품 권한 거부, 선택적 철회와 장애 복구를 실측한다. 애플리케이션의 원래 설정을 보존하고, 중단 시 신규 접속을 멈춘 뒤 검토한 이전 경로로 돌린다. Unix 로컬 소켓과 [Windows 로그인별 명명된 파이프](windows-stream.ko.md)를 지원한다. 각 프로세스는 핸드셰이크를 포함해 최대 256개 동시 연결을 처리한다. 시스템 파일 한도와 소켓 경로 길이도 확인한다. 반쪽 종료가 필요한 프로토콜과 UDP는 지원하지 않는다. Redis·Valkey·Memcached·PostgreSQL·MySQL은 [채널별 명령 검사](stream-commands.ko.md)를 켜면 개별 요청도 확인한다.

### 재현한 시험

[두 DB의 쿼리와 철회](../benchmarks/results/stream-databases.json) · [인증서별 자동 등록과 재시작](../benchmarks/results/stream-agents.json) · [상호 TLS Redis](../benchmarks/results/stream-redis.json)

실제 로컬 프로세스에 시험용 명부, 독립 경보, 승인과 시범 시간을 사용했다. 클라이언트 경로 동기화 시험의 조회 간격은 1초다. Redis 시험은 96개 연결을 열어 두고 차례로 요청했다. `selected_pings_accepted_after_ack`는 경보 응답 후 새로 보낸 요청에 대한 확인값이다. 운영 환경의 지연 보장은 아니다. [재현 명령](stream-access.md#reproduce-the-trials)을 참고한다.

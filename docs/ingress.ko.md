# 외부로만 연결하는 장비와 TCP 서비스 보호

[English](ingress.md) · [자산 목록 운영](inventory.ko.md) · [관리 시스템 연동](catalogs.ko.md) · [독립 승인과 배포](onboarding.ko.md)

| 환경 | 연결 방법 | 증거 |
|---|---|---|
| 방화벽, 네트워크 장비, 운영체제 로그 | Syslog over TLS | 인증된 송신기와 로그의 시각·분류 |
| 여러 서비스가 있는 수집기 | OTLP/HTTP JSON | 인증된 수집기와 서비스별 작업 유형 |
| 수신 포트를 열 수 없는 사내 시스템 | 전송기가 JSONL이나 SQLite에서 필요한 필드만 HTTPS로 전달 | 수신 확인, 재시도, 정상·지연·누락 수 |
| 실행 전 검사 훅이 없는 TCP 서비스 | 클라이언트 인증서를 검사하는 HAProxy와 현장 정책 연동 | 새 연결의 허용·거부 횟수와 적용 중인 정책 버전 |

로그를 수신해도 서비스의 권한이나 연결 상태는 바뀌지 않는다. 새 TCP 연결을 거부하려면 아래 HAProxy 절차와 해당 서비스의 접근 경로 통제가 필요하다.

## 1. 장비에서 중앙으로 보내기

전용 수신기 홈과 관리자가 소유한 비공개 설정 디렉터리를 준비한다. 수신기와 송신기에는 서로 다른 개인키가 필요하다. 수신기는 서버 인증서를 제시하고 신뢰한 클라이언트 CA에 연결되는 인증서의 DNS 이름을 확인한다. 송신기는 서버 이름과 서버 CA를 확인한다. 개인키의 유닉스 파일 권한은 소유자 전용으로 둔다.

다음은 `inventory.json` 예시다. 기본 수신 주소는 `127.0.0.1`이다. 원격 장비를 연결할 때는 각 `source.listen`에 허용한 내부 IPv4 주소를 명시한다. 접근 가능한 송신기를 방화벽과 전용 인증서 발급 정책으로 한정한다.

```json
{
  "tenant": "office",
  "catalogs": [
    {
      "id": "network", "kind": "syslog-tls", "domain": "network",
      "source": {"port":6514,"cert":"server.pem","key":"server.key","client_ca":"ca.pem","dns_suffix":"devices.example.invalid"}
    },
    {
      "id": "apps", "kind": "otlp-http",
      "source": {"port":9443,"cert":"server.pem","key":"server.key","client_ca":"ca.pem","dns_suffix":"collectors.example.invalid"}
    },
    {
      "id": "billing", "kind": "events-http", "domain":"database", "codes":["read","export"], "flags":["managed"],
      "source": {"port":9444,"cert":"server.pem","key":"server.key","client_ca":"ca.pem","dns_suffix":"agents.example.invalid","peers":["one.agents.example.invalid"]}
    }
  ]
}
```

```bash
immunity --home .immunity/hub onboard receive inventory.json --interval 10
# 다른 터미널에서 마지막 상태 확인
immunity --home .immunity/hub onboard connections --history
```

`receive`가 수신과 자산 등록을 함께 수행한다. 일반 `connect`는 수신 포트를 열지 않는다. 그룹마다 하나의 TCP 포트를 지정한다. 한 프로세스에 수신 그룹은 최대 8개, 그룹당 동시 연결은 최대 32개다. 송신 인증서에는 DNS SAN이 정확히 하나 있어야 한다. 와일드카드와 접미사 자체는 허용하지 않는다. 발급 권한이 넓은 CA를 그대로 신뢰하지 말고 지정한 이름만 허용하려면 `peers`를 둔다.

- [Syslog](https://www.rfc-editor.org/rfc/rfc5425)는 TLS에서 길이를 바이트 단위로 앞에 붙이는 방식만 지원한다. [RFC 5424](https://www.rfc-editor.org/rfc/rfc5424)의 버전 1 헤더와 시간대가 있는 시각이 필요하다. [rsyslog](https://docs.rsyslog.com/doc/configuration/modules/omfwd.html)에서는 `omfwd`, `TCP_Framing="octet-counted"`, `RSYSLOG_SyslogProtocol23Format`을 사용한다. 호스트명과 본문을 버리고 승인한 MSGID 또는 `syslog.시설번호.심각도`를 남긴다. 인증된 중계기 한 대가 여러 장비 로그를 대신 보내면 그 중계기 하나로 보인다. 개별 장비 구분이 중요하면 장비마다 인증서를 별도로 발급한다.
- [OTLP/HTTP](https://opentelemetry.io/docs/specs/otlp/)는 `POST /v1/logs`에 JSON과 선택적 gzip을 사용한다. [Collector의 HTTP 내보내기](https://github.com/open-telemetry/opentelemetry-collector/tree/main/exporter/otlphttpexporter)에서 `encoding: json`을 선택한다. 서비스 네임스페이스와 이름을 구분하며 `instances: true`를 설정하면 인스턴스도 구분한다. gRPC, 바이너리 Protobuf, 지표, 추적 데이터는 이 입력의 범위 밖이다.
- `events-http`는 `POST /v1/events`에 `time`과 `event`를 포함한 객체의 배열을 보낸다. 원격 입력이 라벨, 실행 명령이나 주소를 지정할 수 없다. `codes`의 승인한 코드만 평문으로 유지하고 나머지는 키 기반 지문으로 바꾼다. `flags`에 명시한 항목은 필수 불리언이다. 시간은 UTC 초 또는 시간대가 있는 ISO 시각을 사용한다.

## 2. 장비 쪽 전송기

아래 `ship.json`은 로컬 기록의 필드를 매핑한다. 기록이 `{"at":...,"action":"read","user":"...","managed":true}` 형태인 경우다. 훈련용 라벨과 민감한 본문은 전송 항목으로 선택할 수 없다. JSONL 외에 완전한 JSON·CSV 스냅샷과 `{"sqlite":"app.db","table":"audit"}`도 지원한다.

```json
{
  "id":"billing",
  "origin":"https://observer.example.invalid:9444",
  "cert":"client.pem","key":"client.key","ca":"server-ca.pem",
  "source":{"file":"events.jsonl"},
  "fields":{"time":"/at","event":"/action","actor":"/user","codes":["read","export"],"flags":{"managed":"/managed"}}
}
```

```bash
immunity --home .immunity/sender onboard ship ship.json --interval 10
```

- 이벤트 코드는 전송기와 수신기 양쪽에서 허용해야 원래 이름으로 남는다. `fields.milliseconds`는 밀리초 입력을 지정한다. 노드별로 같은 수신기 ID와 홈을 유지한다.
- 사용자 식별자는 기본적으로 송신기와 서비스에 따라 다른 키 기반 지문으로 바뀐다. 중앙의 두 소스가 같은 사용자 체계를 신뢰할 때만 전송기들에 같은 `fields.actor_env`를, 수신 그룹들에 같은 `trusted_actor_env`를 설정한다. 두 역할에는 서로 다른 키를 사용한다. 두 환경변수 이름은 `DI_SUBJECT_`로 시작하며 키는 각각 32바이트 이상이다. 수신기의 명시적 `peers` 목록이 필요하다. 송신기가 잘못된 사용자 정보를 보내면 연결한 사건도 부정확해질 수 있다.
- 시스템 ID를 구하려면 `immunity onboard member-id office billing`의 표준 입력에 `["one.agents.example.invalid"]`을 전달한다. OTLP에서는 DNS 이름 뒤에 네임스페이스·서비스 이름과 선택한 경우 인스턴스 ID를 붙인다. [기존 검토 사례·서명된 신호 매핑](inventory.ko.md)을 이 ID에 연결한다. 수신 중인 로그는 자동으로 정상 표본이 되지 않는다.

## 3. 장애와 용량 관리

HTTPS는 저장 트랜잭션이 끝나야 성공을 응답한다. 재시작 전에 대기하던 레코드와 아직 유효한 중복 지문을 다시 읽는다. JSONL은 수신 확인 이후 커서를 갱신한다. 연결 실패 시 커서를 유지하고 반복 모드에서 재시도한다. 오래되거나 손상된 로컬 기록은 `expired`와 `rejected`를 집계해 `delivery_gap`으로 보고하고 건너뛴다. 이런 경우 원본을 운영자 정책에 맞게 별도로 보존한다. Syslog에는 응용 계층의 건별 수신 확인이 없으므로 발신 장비에서도 전송 오류를 감시해야 한다.

- 시간 허용 범위는 최근 300초 이내와 최대 5초 앞선 시각이다. 내용이 완전히 같은 레코드는 중복 처리하므로 서로 다른 사건은 고유한 ID나 정밀한 시각을 제공한다.
- HTTP 한 번에 최대 512건, 크기는 압축 전후 각각 최대 2MiB다. 일반 이벤트와 Syslog 한 건은 최대 64KiB다. 수신기는 한 번에 512건씩 처리하고 남은 기록이 있으면 다음 주기를 앞당긴다.
- 그룹당 기본 512개 구성원을 허용한다. `member_limit`을 1~4,096으로 지정할 수 있으며 전체 자산 수 상한은 4,096개다. 미처리 기록과 중복 지문을 합친 상한은 그룹당 32,768건, 발신기당 4,096건이다. 상한에 걸리면 HTTPS에는 429를 응답하고 Syslog 연결은 닫는다. 사용량이 많은 그룹은 분리한다.
- `catalogs[].receiver`의 `pending`은 해당 처리 후 남은 수, `committed`는 이번에 처리한 수다. `accepted`, `duplicates`, `rejected`, `full`은 현재 프로세스의 누적값이다. 설계나 전달에 실패한 자산은 재시도하되 다른 장비의 진행을 허용한다.
- 리스너 주소·인증서·신뢰 범위·전송 형식을 바꾸기 전 송신을 멈추고 `pending`이 0인지 확인한다. 설정 변경으로 다른 수신 경로가 생기면 이전 경로의 대기 기록을 자동으로 이관하지 않는다. 개인키나 인증서를 교체했다면 수신기를 재시작한다. 종료 후 `receiver_stopped`로 표시되면 상세 항목은 마지막 관측치다.

## 4. HAProxy에서 새 TCP 연결 검사하기

[HAProxy SPOE](https://github.com/haproxy/haproxy/blob/master/doc/SPOE.txt)는 프런트엔드 이름과 검증된 클라이언트 인증서의 SHA-256만 전용 유닉스 소켓으로 전달한다. 검사기는 서비스별 인증서 허용 목록과 승인된 `network.connect` 정책을 함께 확인한다. TCP 서비스의 비밀번호와 애플리케이션 요청은 검사기에 보내지 않는다.

다음은 `routes.json` 예시다. 파일 경로는 설정 디렉터리 기준이다. 서버 PEM은 인증서와 개인키를 담으며 권한은 소유자 전용으로 제한한다. `clients[].cert`는 클라이언트 공개 인증서다.

```json
{
  "tenant":"office","system":"gateway","client_ca":"clients-ca.pem","server_pem":"server-bundle.pem",
  "services":{
    "archive":{"listen":"127.0.0.1","port":9445,"local_port":16379,"sensitive":true},
    "jobs":{"listen":"127.0.0.1","port":9446,"local_port":16380,"sensitive":false}
  },
  "clients":[
    {"cert":"worker.pem","managed":true,"services":["archive","jobs"]},
    {"cert":"contractor.pem","managed":false,"services":["jobs"]}
  ]
}
```

1. `immunity onboard haproxy-spec routes.json --gate > spec.json`으로 등록 계약을 만든다. 권한과 대상이 같은 클라이언트 인증서를 서비스마다 등록한다. 하나의 계약에 서비스 1~16개, 인증서 최대 1,024개를 지원한다.
2. `network.connect` 작업의 검토 자료에서 `request.operation`은 `open_archive`, `open_jobs`처럼 `open_` 뒤에 서비스 ID를 붙인다. 요청 본문과 감사 기록에 `sensitive`와 `managed` 불리언을 둔다. [독립 검증, 승인 서명, 시범 적용](onboarding.ko.md)을 거친 뒤 일반 현장 노드를 기동한다. 단순 설정 생성만으로 정책이 적용되지는 않는다.
3. 전용 POSIX 서비스 계정을 사용하고, 유닉스 소켓 디렉터리가 짧은 절대 경로에 있도록 한다. 아래 명령은 새 디렉터리를 생성하고 설정을 검증한다. 운영자의 별도 적용 절차로 HAProxy를 실행한다.

```bash
immunity onboard haproxy-config routes.json ./private-edge
haproxy -c -f ./private-edge/haproxy.cfg
immunity onboard haproxy-agent routes.json ./private-edge --site-port 9461 --site-key-env DI_SITE_CLIENT
```

4. 운영 현황을 확인하려면 일반 현장 노드에 전용 `monitor_env`를 구성하고 관찰 홈의 목록에 아래 그룹을 추가한다. 관찰기에는 공개 계약과 모니터링 키만 필요하다. 서비스마다 마지막 검사 시각과 허용·거부 결과를 구분한다. 미사용 서비스는 `listed`로 표시한다.

```json
{"id":"databases","kind":"haproxy","source":{"spec":"spec.json","node":"office","port":9461,"key_env":"DI_MONITOR_GATEWAY"}}
```

**운영 제약** — 클라이언트가 접속 시점부터 상호 TLS를 지원하고 HAProxy가 TLS를 종료할 수 있어야 한다. 생성한 설정은 로컬 `127.0.0.1`의 고정 포트에 연결한다. 우회 접속이 가능한 다른 주소와 원본 포트의 접근 제어는 운영자가 점검한다. 엔진이나 검사기가 중단되면 새 연결은 거부된다. 기존 세션 종료, SQL 문장별 인가, 복구 작업, 원본 프로토콜이 직접 수행하는 TLS 협상은 별도 통제가 필요하다. 승인된 대상·클라이언트 권한·클라이언트 CA를 바꾸면 계약과 설정을 다시 생성하고 검증한다.

[실제 수신 시험](../benchmarks/results/receiver-lab.json) · [HAProxy와 Redis](../benchmarks/results/haproxy-lab.json) · [OpenAI 필드 변환 실험](../benchmarks/results/haproxy-model.json) · [실험 재현](inventory-labs.md)

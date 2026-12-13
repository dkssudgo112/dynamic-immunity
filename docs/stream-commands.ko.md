# Redis 명령과 PostgreSQL·MySQL 실행을 중계 경로에서 검사하기

[English](stream-commands.md) · [13번 세션 설정](stream-access.ko.md) · [관찰용 계획 파일](stream-command-plan.json) · [실측 결과](../benchmarks/results/stream-commands.json)

Redis 관리자는 앱이 사용하는 접속 경로를 바꿔 명령을 검사할 수 있다. 기존 서버에 설치만 하거나 HAProxy의 연결 검사, Envoy의 TCP 검사, OpenTelemetry 수집만 켜면 명령 검사가 실행되지 않는다. 직접 연결과 이미 열려 있던 연결은 이 경로 밖에 있다.

```text
앱 → 계정 전용 소켓 → stream-agent → 상호 TLS → fleet-serve → 전용 소켓 또는 상호 TLS → 원본 서비스
                                                  ├─ 접속자 인증서와 현재 명부
                                                  ├─ 명령별 범위, 빈도와 현장 정책
                                                  └─ 선택한 작업의 서명된 학습 정책
```

게이트웨이는 요청을 평문으로 볼 수 있는 신뢰 지점이다. 인증 정보와 데이터가 프로세스 메모리를 거친다. 접근을 제한하고 제품의 인증과 권한 검사를 유지한다. PostgreSQL `trust`나 중계 계정만으로 로그인되는 소켓은 피한다. 아래 단계는 격리한 시범 환경에서 시작한다.

## 1. 현재 앱의 명령 확인하기

[세션 가이드](stream-access.ko.md)의 `items.csv`, `roster.json`과 동일한 역할을 쓰는 [예제 계획](stream-command-plan.json)을 비공개 폴더의 `plan.json`으로 복사한다. 실제 도메인·소켓·접두사는 그 폴더에서만 편집한다. Redis만 시험할 때는 `caches` 채널과 `cache-tier` 역할만 남긴다. 기존 계획에는 필요한 채널만 `inspection`에 추가할 수 있다.

```json
{
  "inspection": {
    "caches": {
      "protocol": "redis", "mode": "observe",
      "max_batch": 2, "reads_per_second": 100,
      "namespaces": {
        "orders": {"prefix": "ord:", "commands": ["GET", "SET", "MGET", "DEL"]},
        "finance": {"prefix": "fin:", "commands": ["GET", "MGET"]}
      }
    }
  }
}
```

1. [13번 등록 절차](stream-access.ko.md)의 `stream-config`와 `stream-check`를 실행한다. `inspection` 출력에서 채널, 방식과 필요한 작업을 확인한다. 설정 준비와 명부 조회만으로 제품에 연결되지는 않는다.
2. 서명한 현장 정책과 승인한 인증서를 준비하고 수집기, `fleet-serve`, `stream-agent`를 실행한다. 앱의 Redis 접속 대상을 `$SOCKETS/cache.sock`으로 전환하고 원래 인증 방식을 사용한다. 기존 연결 풀을 비우고 재접속한다. 시범 계정으로 허용·거절 동작을 확인한 뒤 직접 경로를 통제한다.
3. `observe`에서는 지원하는 형식의 요청을 전달하고 거절했을 요청을 `would_deny`에 기록한다. 잘못된 프레임과 지원하지 않는 전송 방식은 관찰 중에도 연결을 종료한다. `inspection`을 생략한 채널은 기존 세션 검사만 수행한다.
4. 검토를 마친 채널만 `gate`로 바꾼다. `service.access`와 출력에 표시된 작업 모두를 현장 설정과 승인된 정책에 포함한다. 예제 Redis에는 `service.read`와 `service.write`가 추가된다. 계획 변경 시 새 폴더에서 설정을 다시 만들고 해시, 명부, 현장 파일, 에이전트 프로필을 재검토하고 재시작한다.

`gate`는 거절한 명령을 전송하기 전에 해당 연결을 닫는다. 앞서 처리된 명령은 유지된다. 쓰기 자동 재시도와 연결 풀의 재접속 정책을 검토한다. 복구 시 신규 접속을 멈추고 보존한 이전 설정과 승인된 경로를 복원한 뒤 허용과 거절을 모두 다시 확인한다.

## 2. 각 제품의 승인 범위 정하기

| 제품 | 검사하는 내용 | 주의할 점 |
|---|---|---|
| Redis | [RESP](https://redis.io/docs/latest/develop/reference/protocol-spec/) 배열과 단순 인라인 요청, 분할 전송, 파이프라인을 처리한다. `GET`, `SET`, `DEL` 등은 키의 바이트 접두사와 허용 명령을 함께 대조한다. | 접두사는 서로 겹칠 수 없다. `MGET`, `MSET`, `DEL` 등은 모든 키가 같은 범위에 있어야 한다. `HMGET`은 필드 수를 센다. `AUTH`, `HELLO`, `PING` 등은 제품에 전달하며 업무 검사 수에 넣지 않는다. |
| PostgreSQL | [프로토콜 3.0·3.2](https://www.postgresql.org/docs/current/protocol-message-formats.html)의 일반 질의와 `Parse → Bind → Execute`를 추적한다. 실패한 실행 주기가 끝나면 준비된 문장과 포털 기록을 비운다. | [실행 흐름](https://www.postgresql.org/docs/current/protocol-flow.html) 중 `COPY`, 별도 취소 연결, 내부 TLS·GSS 협상은 지원하지 않는다. 오류 뒤에는 문장을 다시 준비해야 할 수 있다. |
| MySQL | 서버 인사와 인증을 중계한다. [일반 질의](https://dev.mysql.com/doc/dev/mysql-server/latest/page_protocol_com_query.html)와 [서버가 발급한 문장 ID](https://dev.mysql.com/doc/dev/mysql-server/latest/page_protocol_com_stmt_prepare.html)를 대조한다. | Classic 4.1의 단일 결과와 EOF 구분자를 사용한다. 추가 질의 속성, 압축, 내부 TLS 전환, EOF 생략, 커서, 장문 파라미터 분할 전송은 지원하지 않는다. |

Redis의 [지원 명령 목록](../src/dynamic_immunity/control/commands.py) 밖에 있는 `SCAN`, `KEYS`, 스크립트, 모듈, `MULTI/EXEC` 등은 차단 모드에서 거절한다. `SET GET`도 별도 읽기 권한이 필요하므로 허용하지 않는다. 트랜잭션이 필요 없는 파이프라인만 사용한다. `HGETALL` 같은 전체 컬렉션 조회는 `service.export`다. 실제 응답 크기를 세지는 않는다. 한 요청은 최대 1 MiB, Redis 배열은 최대 1,024개 항목이다. SQL 세션은 종류별 최대 256개의 핸들을 추적한다. 내부 암호화가 필수인 클라이언트는 세션 전용 경로나 [앱 검사](databases.ko.md)를 사용한다.

SQL은 **드라이버가 보내는 문장 바이트 전체**의 SHA-256을 `statements`의 키로 쓴다. 아래 예시는 [예제 계획](stream-command-plan.json)의 준비된 두 문장이다.

```bash
printf '%s' 'SELECT amount FROM amounts WHERE id=$1' | immunity onboard statement-id
printf '%s' 'SELECT amount FROM amounts WHERE id=?' | immunity onboard statement-id
```

공백, 주석, 개행과 드라이버의 초기 설정문도 영향을 준다. 예제 MySQL은 `SET NAMES 'utf8mb4' COLLATE 'utf8mb4_0900_ai_ci'`와 `SET @@session.autocommit = ON`을 등록한다. 검토자가 문장별 `resource` 별칭, `target`과 예상 작업량 `units`를 정한다. 하나의 작업만 하는 문장과 권한을 좁힌 DB 계정을 사용한다. 준비된 문장은 실행할 때마다 판정한다. 바인딩 값, 실제 행 수, 저장 프로시저 내부나 결과 데이터는 평가하지 않는다. 행별 권한은 DB에서 유지한다.

## 3. 읽기 급증과 학습 결과 사용하기

- `max_batch`는 요청 단위 수의 상한이다. `reads_per_second`는 같은 서비스 세대와 인증서 주체가 연 모든 연결의 읽기·반출 시도를 합산한다. 100 ms 구간 단위로 최근 1초와 경계 구간을 포함한다. 예제 한도는 실험용이다.
- 직전 구간을 제외하고 최근 5분 중 읽기가 있었던 최대 60초를 비교한다. 8초 이상 표본이 있고 현재 합계가 8단위와 중앙값의 4배를 모두 넘으면 `surge`다. 기존 정상 범위의 요청 8건 이후 새 명령·자원 조합과 UTC 6시간대 변화도 구분한다. 이 변화만으로 접근을 거절하지 않는다.
- 차단 모드에서 `service.bulk`와 `service.anomaly`를 현장의 독립 신호와 결합할 수 있다. 중앙 전송은 `--share-attempts`와 채널의 `"share_findings": true`를 함께 승인했을 때만 켜진다. 서비스 세대와 인증 주체별로 각 신호를 30초 구간마다 최대 한 번 보낸다.
- 현장에는 최근 7일 이내의 표본을 전체 채널 합산 최대 8,192건 보관한다. 명령명, 자원 별칭, 수량 구간, 시간대와 가명 주체가 포함된다. 원본 키·값, 인증 인자, SQL과 파라미터는 표본에 넣지 않는다. 별칭에 개인 정보나 실제 자산 이름을 넣지 않는다.

```bash
umask 077
immunity --home OFFICE control --config office.json command-samples caches --limit 100 > review.json
immunity --home OBSERVER onboard connections --history
```

`review.json`의 각 사례는 라벨이 없다. 담당자가 별도 근거로 `normal` 또는 `incident`를 확인한 사례만 `label`을 붙이고 [제품 등록·독립 검증·승인·시범 배포](onboarding.ko.md)에 사용한다. 통과한 명령도 제품에서 거절될 수 있다. 시험 예제는 `service.read`의 `/resource`와 `/batch`를 사용해 한 범위의 묶음 조회를 구별한다. [시험 코드](../scripts/command_lab.py)의 `panel`은 독립된 합성 사례다.

승인된 학습 정책을 실제 판정에 쓰려면 같은 조직의 별도 제품 노드에서 `onboard watch roles/site.json --port 9192`를 실행한다. `onboard status roles/site.json`의 `registration.contract`를 대조하고 `gate` 채널에 아래 `adapter`를 추가한다. 예제의 계약 값은 실제 승인한 해시로 바꾼다.

```json
{"adapter":{"system":"cache","contract":"<approved SHA-256>","port":9192,
            "key_env":"DI_COMMAND_CACHE","targets":["service.read"]}}
```

제품 노드의 `DI_SITE_CLIENT`와 중계 프로세스의 `DI_COMMAND_CACHE`에 같은 전용 키를 별도로 배포한다. 읽기 한도 등으로 이미 거절된 요청은 제품 노드로 보내지 않는다. 지정 작업은 로컬 제품 노드의 서명 응답도 필요하다. 연결 실패, 계약 불일치, 입력 형식 변화, 상태 만료 또는 철회 시 전달을 중단한다. 일반 경로의 원본 트래픽을 모델로 보내지 않는다.

## 4. 운영자가 확인할 값

`stream_opened`는 실제 백엔드 연결, `stream_command_observers`는 관찰이 발생한 서비스, `stream_command_gates`는 최근 승인 범위 안의 명령을 판정한 서비스 수다. `command_checks`에서 `seen`, `verified`, `denied`, `unknown`, `invalid_frames`, `adapter_denied`, `adapter_errors`를 구분한다. `--require-gates`에서 필요한 작업이 남아 있으면 `awaiting_commands`, 제품 정책을 확인할 수 없으면 `command_policy_unavailable`을 확인한다. [독립 명부](connecting-products.ko.md)의 경로에 `"backend":true`와 `"targets":["service.access","service.read","service.write"]`를 함께 지정하면 세 가지 검사와 실제 연결을 각각 요구한다.

[격리 시험과 재현 명령](stream-commands.md#reproduce-the-checks)은 합성 데이터, 시험용 승인과 가상 심사 시간을 사용한다. 서비스 처리량과 지연은 현장 부하로 따로 측정한다.

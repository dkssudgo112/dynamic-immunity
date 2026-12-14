# 서버 안에서 캐시를 검사하고 쓰기 확정 전에 중단하기

[English](write-protection.md) · [세션 경로와 앱 직접 연결](stream-commands.ko.md) · [서버 모듈 실측](../benchmarks/results/cache-modules.json) · [제품 5종 실측](../benchmarks/results/stream-commands.json)

| 운영 환경 | 적용할 검사 | 중단 시점 |
|---|---|---|
| Redis·Valkey 전용 계정 | 아래 서버 모듈과 계정 ACL | 데이터 쓰기 전, 조회 결과 반환 전 |
| Redis·Valkey·Memcached 중계 또는 앱 직접 호출 | `requests`와 `protect_writes` | 변경 명령 전송 전, Redis 트랜잭션의 `EXEC` 전 |
| PostgreSQL·MySQL 중계 | 명시적 트랜잭션과 `protect_writes` | 열린 트랜잭션의 결과를 검사한 뒤 `COMMIT` 전달 전 |
| 전용 DB 연결을 감싼 `Direct` | 호출별 트랜잭션과 `protect_writes` | 응답과 변경 행 수 확인 후 커밋 또는 롤백 |

## 1. Redis·Valkey 서버에서 직접 검사하기

[세션 설정](stream-access.ko.md)의 명부와 [예제 계획](stream-command-plan.json)을 사용한다. 시범 계정용 `caches` 채널만 `gate`로 바꾸고 서비스에 맞는 `protocol`을 지정한다. `requests`와 `responses`의 크기 및 금지 문자열을 검토한다. `stream-config` 출력의 검토한 해시를 `REVIEWED_CONFIG`로 지정한다. 이 경로는 명부와 계획에서 빌드 입력만 가져온다. 게이트웨이나 에이전트를 구동할 필요가 없다.

```bash
umask 077
immunity onboard cache-module bundle/inventory.json caches reports private-build \
  --sha256 "$REVIEWED_CONFIG"
cd private-build
cc -std=c11 -O2 -fPIC -shared -I "$SERVER_INCLUDE" di_guard.c -o di_guard.so
```

서버 제품에 맞는 공식 소스의 `src` 폴더를 `SERVER_INCLUDE`로 사용한다. Linux에서는 위 명령을, macOS에서는 `-shared` 대신 `-bundle -undefined dynamic_lookup`을 쓴다. `di_guard.c`, `policy.h`, `account.acl`과 빌드 파일은 비공개로 보관한다. 모듈은 서버 프로세스 안에서 동작한다. 출처와 코드를 검토하고 시험 서버에서 먼저 검증한다. CLI는 서버에 접속하거나 계정을 만들지 않는다.

1. [Redis 모듈 API](https://redis.io/docs/latest/develop/reference/modules/modules-api-ref/) 또는 [Valkey 모듈 API](https://valkey.io/topics/modules-api-ref/)를 지원하는 독립 시험 서버에서 `loadmodule /absolute/path/di_guard.so`를 서버 설정에 추가한다. 모듈이 로드되고 명령이 등록된 뒤에 계정 규칙을 적용한다.
2. 새 계정 전용 `account.acl` 한 줄을 검토한다. 기본값은 `off`다. 기존 사용자에 `reset`을 적용하면 원래 권한이 초기화된다. 별도로 인증 수단을 배포하고 해당 계정만 활성화한다. 원본 명령 권한이나 광범위한 권한 그룹을 추가하면 보호 범위가 바뀐다.
3. 관리 계정에서 `DI.STATS`를 확인한다. 네 정수는 자동 전환 지원 여부, 모듈 성공, 입력·실행 거절, 출력 보류 건수다. 서버 자체 ACL 거절은 모듈 호출 전에 끝날 수 있다. 카운터는 프로세스가 재시작되면 초기화된다.
4. 첫 값이 1이면 전용 계정의 일반 `GET`, `MGET`, 옵션 없는 `SET`, 단일 키 `DEL`을 모듈 명령으로 전환한다. 0이면 `DI.GET`, `DI.MGET`, `DI.SET`, `DI.DEL`을 사용한다. 일반 명령은 생성된 ACL로 차단된다. 등록하지 않은 키와 명령, 혼합 범위, 금지한 요청과 다중 응답을 시험하고 다른 계정과 원본 값을 대조한다.
5. 교체 시 이 계정의 신규 접속을 중지하고 기존 연결도 종료한 뒤 이전 모듈과 계정 규칙을 함께 복구한다. 원본 명령 권한을 임시로 열지 않는다.

서버 한 개와 전용 계정 한 개가 단위다. 읽기 빈도를 계정별로 합산하며 모듈은 로컬 규칙만 사용한다. 외부 서명 판정이 필요한 `adapter` 설정은 생성 단계에서 거절한다. Lua·트랜잭션·다른 명령은 전용 계정에 부여하지 않는다. 해당 작업은 중계 경로를 사용한다. 클러스터, 복제, 장애 전환과 관리형 서비스의 모듈 설치는 이 단독 서버 시험에 포함되지 않았다.

## 2. Lua에서 허용한 작업만 실행하기

```bash
immunity onboard script-review < reviewed.lua
```

분석기는 원문을 실행하지 않는다. 정적인 `redis.call`, 번호가 확정된 `KEYS`·`ARGV`, 지역 별칭과 `if/else` 양쪽의 호출을 추적한다. 출력에는 원문과 문자열 값이 없다. `analyzed`는 분석이 끝났다는 뜻이며 실행 권한은 생기지 않는다.

차단 모드에서는 원문 해시가 일치해도 호출 명령, 키 번호, 인자 범위와 쓰기 여부가 등록 내용과 일치해야 한다. 쓰기 값은 검토한 `ARGV`로 제한한다. 동적 명령, 계산한 키, 반복문, 임의 함수와 지원 밖 문법은 `unresolved`로 처리하며 종료 코드는 2다. [지원 구문](../src/dynamic_immunity/control/lua_review.py)을 벗어나는 기존 스크립트는 배포 전에 검토한다. 같은 연결에서 확인한 스크립트만 `EVALSHA`로 재사용할 수 있다.

## 3. 캐시 쓰기 전 판정

기존 `gate` 채널에 다음 필드를 추가한다. 문자열 검사는 대소문자를 구분하는 UTF-8 바이트 일치다.

```json
{
  "requests":{"max_bytes":65536,"deny_contains":["restricted-input"]},
  "responses":{"max_bytes":65536,"max_items":100,"deny_contains":["restricted-output"]},
  "protect_writes":true
}
```

입력은 키와 데이터 인자를 검사한다. 인증 인자를 증거로 사용하지 않는다. 성공 응답이 제한에 걸릴 수 있거나 형식을 확정할 수 없는 변경은 전달하지 않는다. 대표적으로 Redis의 기본 `SET`·`MSET`과 단순 `SET` 결과를 반환하는 검토된 Lua가 지원된다. 읽기를 포함하는 변경 큐에서는 앞선 `SET`으로 값을 확정한 키의 `GET`만 예측한다. 기존 값을 알아야 하는 변경 큐는 `EXEC` 전에 거절한다. Memcached는 `STORED`, `DELETED` 같은 정해진 성공 응답을 확인한다.

[Redis 트랜잭션](https://redis.io/docs/latest/develop/using-commands/transactions/)에는 실행 후 일괄 롤백이 없다. 이 기능은 정상 응답을 사전 검토한다. 서버 내부 오류, 장애 또는 응답 유실이 발생하면 원본 값을 확인하고 재시도한다. 향후 조회까지 금지할 값이라면 `requests`에도 같은 규칙을 지정한다.

## 4. DB 변경을 커밋 전에 확인하기

승인한 `gate` 채널에 `responses`, `"protect_writes": true`와 `"max_affected_rows": 1`을 설정한다. 마지막 값은 트랜잭션 전체의 서버 보고 변경 행 수 상한이며 기본값은 `max_batch`다. [실제 시험 설정](../scripts/command_lab.py)의 `policy_for`를 참고한다.

- 중계 경로에서는 `BEGIN` 또는 `START TRANSACTION`, `COMMIT`, `ROLLBACK`과 개별 변경 문장을 `service.write`로 각각 등록한다. 제어문은 단순 질의로 보낸다. `immunity onboard statement-id`로 정확한 바이트를 대조한다. 자동 커밋 상태의 단독 변경, 여러 문장, 임의 DDL과 미확인 트랜잭션 상태는 거절한다.
- PostgreSQL은 `ReadyForQuery`의 상태와 `CommandComplete`의 행 수, `RETURNING`의 행을 검사한다. 확장 프로토콜은 `Sync`당 한 번 실행한다. 필요한 경우 드라이버의 `DEALLOCATE ALL`을 별도 관리 문장으로 등록한다. MySQL은 `InnoDB` 등 트랜잭션 저장소에 한해 OK 패킷의 상태와 행 수를 사용한다.
- 처리 중 제한에 걸리면 결과를 보류하고 백엔드 연결을 닫아 미커밋 작업을 롤백시킨다. `Direct.query`는 유휴 전용 연결에서 한 호출에 한 트랜잭션을 소유하고 실패 시 직접 롤백한다. 트랜잭션을 시작하는 명령만으로 쓰기 검사 실적을 올리지 않는다.

저장 프로시저, 트리거의 외부 부작용, 시퀀스, 비트랜잭션 테이블과 [MySQL 암묵적 커밋](https://dev.mysql.com/doc/refman/8.4/en/implicit-commit.html)은 복원할 수 없다. 제품 권한과 저장소 종류를 먼저 확인한다. 이미 커밋한 작업이나 커밋 응답 유실은 별도 업무 대사가 필요하다.

`command_checks`의 `input_rejected`, `script_rejected`, `preflight_rejected`, `commit_prevented`는 각각 입력 위반, Lua 검증 실패, 실행 전 거절, 미커밋 변경이 있을 때의 응답 차단 횟수다. 마지막 값은 독립적인 DB 복구 증명에 해당하지 않는다. [시험](write-protection.md#reproduction)에서는 다른 연결이 행 잠금을 획득한 후 실제 값까지 확인한다.

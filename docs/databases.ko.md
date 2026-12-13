# PostgreSQL·MySQL 자동 등록과 실행 전 검사

[English](databases.md) · [측정 결과](../benchmarks/results/database-lab.json) · [서버 시험](../scripts/database_lab.py) · [서명과 현장 배포](managed-gates.ko.md) · [직접 접속용 계정별 뷰](database-views.ko.md)

`immunity onboard`에서 **8번**을 선택하면, 지정한 서버의 이름 범위 안에 새로 생긴 데이터베이스를 읽기 계정으로 찾을 수 있다. 관리자 계정이나 외부 주소 검색은 필요 없다. 자동 등록, 이상 징후 알림, 실제 업무 제한에는 서로 다른 설정이 필요하다.

| 필요한 결과 | 준비할 것 | 확인할 값 |
|---|---|---|
| 목록 자동 갱신 | 서버 CA와 읽기 전용 계정 | `database_listed`와 `listed` |
| 활동 급증 알림 | 같은 서버의 누적 통계 조회 권한과 알림 채널 | `database_metrics`와 `database_surges` |
| 계정별 증거 전달 | 독립적으로 관리하는 감사 자료와 세대별 승인 명부 | `database_feeds`와 `site_emitted` |
| 실행 전 검사 | 승인된 정책, 현장 검사기, 세대별 인증서와 앱 연동 | `database_checked`와 `systems[].gate.targets` |

## 1. 기존 DB를 변경하지 않고 연결하기

저장소 루트에서 다음처럼 시작한다. 주소, 조직 ID, 카탈로그와 접두사는 관리자가 승인한 값으로 바꾼다. 서버 인증서의 호스트명과 CA를 확인하고 `.immunity/sql/database-ca.pem`을 먼저 준비한다. 비밀번호와 계정명은 지정한 환경변수로 실행 계정에만 주입한다. `DI_PRODUCT_`로 시작하는 환경변수 **이름**만 명령에 쓴다.

```bash
python -m pip install '.[databases]'
mkdir -p .immunity/sql
immunity onboard database-config office orders .immunity/sql/observe.json \
  --driver postgresql --host pg.example.invalid --port 5432 \
  --catalog control --prefix orders_ --ca database-ca.pem \
  --username-env DI_PRODUCT_DB_READER --key-env DI_PRODUCT_DB_PASSWORD \
  --activity --notify-above 1000
immunity onboard database-check .immunity/sql/observe.json
immunity --home .immunity/observer onboard connect .immunity/sql/observe.json --interval 10
# 다른 터미널에서 상태와 일별 합계를 읽는다.
immunity --home .immunity/observer onboard connections --history
```

MySQL은 `--driver mysql`과 해당 서버의 주소·포트를 사용한다. 기본 포트는 PostgreSQL 5432, MySQL 3306이다. `database-config`는 새 파일만 쓴다. `database-check`는 실제 TLS 조회 결과를 가명으로 보여 주며 증거를 전송하거나 상태를 변경하지 않는다. `connect`는 연결 이력과 알림을 관리한다. 여러 서버는 고유한 `id`로 `catalogs` 배열에 합친다.

- 기본 조회는 [PostgreSQL pg_database](https://www.postgresql.org/docs/current/catalog-pg-database.html)에서 접속 가능한 DB 또는 [MySQL SCHEMATA](https://dev.mysql.com/doc/refman/8.4/en/information-schema-schemata-table.html)에서 계정이 볼 수 있는 스키마를 사용한다. 밑줄을 포함한 접두사를 그대로 비교하고 시스템 DB와 카탈로그 자체는 제외한다. 발견한 DB에 다시 로그인하지 않는다. `--activity`와 `--notify-above`를 모두 빼면 목록만 남고 `connect`는 추가 관찰이 필요하다는 뜻으로 `attention`과 종료 코드 2를 반환한다.
- `--activity`는 [PostgreSQL pg_stat_database](https://www.postgresql.org/docs/current/monitoring-stats.html)의 `tup_returned`와 삽입·수정·삭제 합계 또는 [MySQL 테이블 I/O 통계](https://dev.mysql.com/doc/refman/8.4/en/performance-schema-table-wait-summary-tables.html)의 `COUNT_FETCH`와 `COUNT_WRITE` 합계를 읽는다. MySQL에는 `performance_schema.table_io_waits_summary_by_table`과 `setup_instruments`의 조회 권한이 필요하다. 해당 통계가 없으면 `database_metrics_missing`으로 표시한다. 수집 설정을 자동 변경하지 않는다.
- 읽기와 쓰기 증가량을 경과 초로 나눈다. 직전 8개 이상, 최대 31개 구간의 중앙값보다 4배를 초과하고 지정한 하한 이상이면 [설정된 알림 채널](channels.md)에 경고를 넣는다. 하한 기본값 0은 알림을 끈다. 통계 감소나 `--max-age` 초과 후에는 기준을 다시 모은다. 제품별 집계 단위가 달라 DB 간 사용량을 직접 비교하기 어렵다. 집계값은 계정 차단 근거로 전송하지 않는다.
- `--history`는 최근 256회 요약과 90일간 일별 합계를 제공한다. 일별 값은 각 조회 시점의 건수를 더한 값이다. 목록 조회 실패나 전부 사라진 응답은 기존 목록을 보존하고 `catalog_error`로 처리한다. 같은 이름의 MySQL DB를 재사용할 때는 통계용 그룹도 새로 지정해 이전 기준을 분리한다.

## 2. 계정별 방어에 사용할 자료 준비

이 단계부터는 DB 관리자와 앱 담당자가 함께 준비한다. 신뢰하는 관리 시스템이 `control` DB에 아래 두 테이블 또는 동등한 뷰를 제공한다. PostgreSQL은 `public` 스키마를 사용한다. 수집기는 조회 권한만 가진다. 업무 사용자가 두 자료를 만들거나 편집할 수 없도록 권한을 분리한다. 도구는 DDL을 실행하지 않는다.

```sql
CREATE TABLE di_directory (
  db_name VARCHAR(64) PRIMARY KEY,
  generation CHAR(32) UNIQUE NOT NULL,
  refreshed_at BIGINT NOT NULL,
  object_id BIGINT NOT NULL
);
CREATE TABLE di_events (
  db_name VARCHAR(64) NOT NULL,
  generation CHAR(32) NOT NULL,
  event_id VARCHAR(64) PRIMARY KEY,
  event_code VARCHAR(63) NOT NULL,
  occurred_at BIGINT NOT NULL,
  actor_id VARCHAR(128) NOT NULL
);
```

- 생성마다 고유한 소문자 16진수 32자리 `generation`을 발급한다. PostgreSQL `object_id`는 해당 DB의 `pg_database.oid`이며 MySQL은 0이다. MySQL의 같은 이름 재생성은 관리 시스템이 구분해야 한다. **먼저 명부에서 철회하고 현장의 거부를 확인한 뒤** DB 교체, 새 세대 발급과 인증서 재발급을 진행한다.
- 시각은 UTC 유닉스 초다. `refreshed_at`은 감사 수집기가 해당 시각까지 처리를 완료했다는 뜻이다. 성공적으로 수집한 구간만 갱신한다. 상태 조회 때마다 현재 시각으로 바꾸면 감사 중단을 숨기게 된다. `occurred_at`이 이 시각을 넘지 않도록 하나의 일관된 스냅샷으로 발행한다. `actor_id`는 앱이 검증한 동일 계정 ID를 사용한다. 원본 SQL과 바인딩 값은 제외한다.
- 한 그룹은 4,096개 DB 이내로 제한한다. 최근 300초에 그룹 8,192건, DB 하나당 512건 이내의 선별된 감사 신호를 사용한다. 한도 초과, 중복 ID와 미래 자료는 오류로 처리한다. `awaiting_grant`와 `database_stale`은 검사 대상에서 제외한다. 기본 최신성 기준은 120초다. 통계와 감사 기록을 같이 볼 때는 두 그룹의 ID를 다르게 지정한다.

## 3. 현장 검사와 앱 연결

```bash
immunity onboard database-config office orders .immunity/sql/managed.json \
  --driver postgresql --host pg.example.invalid --catalog control --prefix orders_ \
  --ca database-ca.pem --username-env DI_PRODUCT_DB_READER --key-env DI_PRODUCT_DB_PASSWORD \
  --zone storage --channel databases --map export_review=database.bulk
immunity onboard database-check .immunity/sql/managed.json
immunity onboard fleet-config .immunity/sql/managed.json .immunity/sql/collector.json \
  --site office=databases --guard office
```

`export_review`는 신뢰한 감사 시스템에서 의미를 검토한 코드로 바꾼다. `managed.json`의 최상위에 `"forward":"collector.json"`을 추가한다. [현장 설정 절차](managed-gates.ko.md)에 따라 서명 키, 서로 독립된 위험 신호, 승인·시범 검증을 통과한 정책과 현장 검사기를 준비한다. 허용할 `database.read`, `database.write`, `database.export` 범위를 정책과 현장 양쪽에서 확인한다.

```bash
immunity onboard database-apps .immunity/sql/managed.json orders .immunity/sql/apps \
  --node office --endpoint https://gate.example.invalid:9443 --dns-suffix apps.example.invalid \
  --username-env DI_PRODUCT_APP_LOGIN --key-env DI_PRODUCT_APP_PASSWORD
immunity --home .immunity/guard-observer onboard connect .immunity/sql/managed.json \
  --interval 10 --require-gates
```

`database-apps`는 조회 시점에 승인된 세대마다 새 비공개 폴더를 쓴다. 새 가입이나 교체 후에는 새 디렉터리에 다시 생성한다. `identity.json`에 지정된 DNS SAN 하나로 전용 클라이언트 인증서를 발급한다. 각 앱에는 해당 폴더와 전용 `client.pem`, `client.key`, `site-ca.pem`, `database-ca.pem`만 전달한다. `database.json`에는 실제 접속 위치와 세대가 있으므로 비공개로 둔다. 개인키와 앱 계정은 수집기와 공유하지 않는다. 공개 저장소에 운영 파일을 올리지 않는다.

```python
from pathlib import Path
from dynamic_immunity.control.managed_client import Client
from dynamic_immunity.control.service import read

def orders_engine(folder, authenticated_actor):
    root = Path(folder).resolve()
    guard = Client(root, read(root / "client.json"))
    operations = {
        "SELECT amount FROM ledger WHERE id = %s": "database.read",
        "UPDATE ledger SET amount = %s WHERE id = %s": "database.write",
        "SELECT id, amount FROM ledger ORDER BY id": "database.export",
    }
    return guard.sqlalchemy(root, read(root / "database.json"), operations, authenticated_actor)
```

`authenticated_actor`는 매번 현재 요청의 인증된 계정 ID를 반환하는 서버 함수다. 제품 자체 권한 확인 후 `with engine.begin() as conn:` 안에서 `conn.exec_driver_sql(검토한_문장, 바인딩_튜플)`로 호출한다. [SQLAlchemy 실행 이벤트](https://docs.sqlalchemy.org/en/20/core/events.html)를 사용하므로 최종 드라이버 문자열을 정확히 등록한다. 요청자가 문장, 역할 또는 인증 주체를 선택할 수 없게 한다.

- 실행과 쓰기 커밋을 다시 검사한다. 미등록 문장, 한 트랜잭션의 계정 변경, 검사 실패와 거부가 발생하면 해당 연결을 폐기한다. 배치는 실행 호출당 한 번 검사한다. 일반 트랜잭션과 트랜잭션을 지원하는 테이블만 사용한다. 자동 커밋·2단계 커밋·암시적 커밋·DDL·저장 프로시저는 지원 범위에서 제외한다.
- 기존 DB 권한과 앱 인증을 유지한다. 별도 도구의 직접 로그인, 원시 DBAPI, 다른 엔진, 이미 읽은 결과에는 적용되지 않는다. 등록한 계정과 SQL의 실제 의미는 운영자가 검토해야 한다. 검사기 장애 시 해당 앱의 정상 작업도 중단될 수 있으므로 격리 시험 후 단계적으로 전환한다.
- 명부는 최대 30초 유효하다. 철회는 다음 조회와 현장 전달 이후에 반영된다. 확인서의 `targets`는 검사한 종류만 보여 준다. 개별 업무의 성공은 별도로 DB 결과와 대조한다.

## 검증한 환경

[실측 결과](../benchmarks/results/database-lab.json)는 macOS arm64에서 PostgreSQL 18.7과 MySQL 8.4.13을 루프백에 띄워 수집했다. 각 제품에서 새 DB 가입, 잘못된 CA와 다른 DB 인증서 거부, 반복 조회 거부, 미커밋 변경 취소, 다른 계정의 정상 수정, 목록 장애, DB 재생성과 재발급을 확인했다. 위험 자료와 승인·관찰 시간은 합성했다. 연결을 재사용한 1행 조회 201회의 95백분위는 각각 1.962ms와 2.247ms였다. 동시 사용자와 원격망 지연은 제외했다.

```bash
python scripts/database_lab.py --postgres-bin /path/to/postgresql/bin \
  --mysql-base /path/to/mysql --rounds 201
```

일반 사용자로 짧은 임시 경로를 지정한다. 필요한 도구는 OpenSSL, OpenSSH, PostgreSQL 서버·초기화 도구와 MySQL 서버다. 시험은 임시 데이터 디렉터리와 소켓만 사용하고 종료할 때 정리한다. 실제 업무 DB 주소와 자격 증명은 받지 않는다.

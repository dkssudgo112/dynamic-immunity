# PostgreSQL·MySQL 직접 접속 계정 보호

[English](database-views.md) · [실험 코드](../scripts/database_views_lab.py) · [측정값](../benchmarks/results/database-views.json) · [카탈로그 등록](databases.ko.md) · [독립 현장 검사](managed-gates.ko.md)

`psql`과 `mysql` 같은 일반 클라이언트가 **승인된 뷰를 통해** 데이터를 읽고 지정한 열을 수정한다. 업무 앱에서 Python을 실행할 필요가 없다. 관리자는 전용 로그인과 원본 테이블, 읽을 열, 수정할 열을 검토한다. 원본 테이블에 직접 접근할 수 있는 권한이 남아 있으면 그 경로에는 뷰의 제한이 적용되지 않는다.

| 운영 경로 | 검사 시점 | 제한 결과 |
|---|---|---|
| [SQLAlchemy 앱](databases.ko.md) | 등록한 SQL 실행과 쓰기 커밋 직전 | 거부 시 연결 폐기와 미커밋 변경 취소 |
| 계정별 조회 뷰 | DB가 문장을 처리하며 현재 권한과 작업자 세션 확인 | 권한이 없으면 조회 결과가 0행 |
| 계정별 수정 뷰 | 조회와 수정 두 권한을 함께 확인 | 대상 행이 보이지 않거나 지정하지 않은 열의 수정이 거부됨 |

**조회 결과가 비면 실패로 처리해야 하는 업무**는 빈 결과를 정상 데이터로 확정하지 않도록 앱에서 별도로 확인한다. 직접 접속은 이미 읽은 값, 실행 중인 문장이나 이전에 실행한 쓰기의 커밋을 취소하지 않는다. 반출을 조회와 구분하거나 커밋 직전 재검사가 필요하면 해당 작업을 별도로 연동한다.

## 1. 연결 범위를 검토한다

1. [DB 등록 안내](databases.ko.md)의 `database-config`, `fleet-config`와 `database-apps`로 세대별 폴더를 만든다. 현장에 `database.read`를 등록하고 수정이 필요하면 `database.write`도 등록한다. 기존 현장 설정에서는 `fleet-gate-config`를 새 파일로 다시 생성해 대상 경로에 `sql_views`가 있는지 확인한다. 서명과 승인·시범 검증을 완료한 정책만 사용한다.
2. 원본은 PostgreSQL `public` 스키마 또는 지정한 MySQL DB에 있는 단일 업무 테이블이다. 운영 DB와 분리한 복제 환경에서 먼저 시험한다. 뷰 소유자는 필요한 열에만 권한이 있는 전용 계정을 사용한다. DBA는 기존 행 수준 정책, 뷰의 정의자 권한, 기본 권한과 트리거에 미치는 영향을 검토한다. 원래 사용자보다 더 넓은 범위의 행을 공개하지 않는다.
3. 업무용 로그인과 갱신용 로그인을 분리한다. 둘 다 TLS를 요구하고, 업무 로그인에는 역할 상속·원본 접근·임의 객체 생성 권한을 주지 않는다. 로그인마다 독립적으로 검증한 감사 시스템의 `actor`를 지정한다. 공유 계정으로 개인을 구분할 수 없다.

`immunity onboard` **9번**에서 안내에 따라 입력하거나 다음 예시처럼 `rules.json`을 준비한다. PostgreSQL 예시이며 MySQL은 `worker`와 각 사용자에 정확한 계정 호스트를 나타내는 `"host":"127.0.0.1"` 같은 필드가 추가로 필요하다. 역할과 호스트는 환경에 맞게 바꾼다.

```json
{
  "table": "ledger",
  "columns": ["id", "amount"],
  "update": ["amount"],
  "worker": {
    "login": "di_windows",
    "username_env": "DI_PRODUCT_SQL_SYNC_USER",
    "key_env": "DI_PRODUCT_SQL_SYNC_KEY"
  },
  "accounts": [
    {"login":"di_east","view":"east","actor":"operator"},
    {"login":"di_west","view":"west","actor":"other"}
  ]
}
```

한 계획은 테이블 한 개, 열 64개 이하와 최대 32개의 서로 다른 로그인·감사 ID를 포함한다. `update`가 빈 배열이면 조회 전용이다. 이름은 소문자 영문자로 시작하고 이후에는 소문자·숫자·밑줄만 쓴다. 승인된 기존 DB에 대해 다음 명령 중 하나를 사용한다.

```bash
immunity onboard database-views .immunity/sql/apps/DB_MEMBER .immunity/sql/rules.json .immunity/sql/views
# 같은 계획을 모든 승인된 프로필에 적용할 때 별도의 새 폴더를 사용한다.
immunity onboard database-views .immunity/sql/apps .immunity/sql/rules.json .immunity/sql/batch --all
```

이 명령은 오프라인으로 파일만 작성한다. 새 DB가 추가되면 최신 `database-apps` 출력에서 새 계획을 준비한다. 키와 기존 앱의 비밀번호를 복사하지 않는다. 생성한 파일에는 계정과 DB 정보가 있으므로 소스 저장소 밖에 보관한다.

## 2. DBA가 설치하고 계정별 권한을 확인한다

| 파일 | 확인할 내용 |
|---|---|
| `install.sql` | 대상 DB 이름, 스키마, 로그인, 보여 줄 열, 수정 가능한 열과 권한 부여문. DB 관리자 승인 후 대상 DB에서만 적용한다. MySQL DDL은 일부만 성공할 수 있어 오류가 나면 다음 단계로 넘어가지 않는다. |
| `check-east.sql`, `check-west.sql` | 각 파일을 해당 계정의 새 연결에서 실행한다. `review` 또는 오류가 나오면 연결을 보류한다. `matched`는 점검한 권한이 계획과 일치했다는 뜻이다. 다른 뷰·저장 프로시저·공유 계정이나 다른 경로까지 검증하지 않는다. |
| `worker.json` | 작업자의 DB 연결, 사용자 연결표, 현장과 인증서 경로. 단일 생성의 `digest`는 정렬한 설정의 SHA-256이다. 일괄 생성 시 `digests.json`에서 해당 회원 값을 선택한다. 설정과 SQL을 모두 검토하고 해시를 별도 보관한다. |
| `withdraw.sql` | 승인한 전용 객체의 권한 회수문이다. 작업자를 중지하고 대상과 의존성을 확인한 뒤 DBA가 적용한다. 테이블과 뷰를 삭제하지 않는다. |

최초 상태에서는 허용 행이 없다. 전용 로그인으로 원본 테이블과 다른 계정의 뷰가 거부되는지 확인한다. 점검 파일은 업무 데이터 없이 권한 메타데이터를 검사한다. PostgreSQL에서 다른 역할이나 스키마 생성 권한, MySQL에서 광범위한 권한이 있으면 검토가 필요하다. 운영 전과 권한 변경 후에 다시 검사한다.

## 3. 허용 상태를 갱신한다

`worker.json` 옆에 해당 DB 세대용 `client.pem`, `client.key`, `site-ca.pem`, `database-ca.pem`을 둔다. 작업자 전용 계정과 비밀번호는 설정한 환경변수로 주입한다. 일반 DB 사용자에게 이 파일들과 인증서를 전달하지 않는다.

```bash
immunity control --config .immunity/sql/views/worker.json database-serve \
  --sha256 REVIEWED_DIGEST --interval 1
```

작업자는 전용 연결에서 상태 테이블만 읽고 갱신한다. 업무 테이블을 읽거나 설치 SQL을 실행하지 않는다. 기본 갱신 간격은 1초이고 0.25~2초를 지원한다. 허용 시간은 최대 5초이며 인증서·서명된 명부·현장 상태가 먼저 만료되면 더 짧아진다. 위험 신호가 수집되고 정책에 반영되는 시간은 별도다. 장애나 시각 불일치로 정상 업무도 제한될 수 있다.

- [PostgreSQL 보안 장벽 뷰](https://www.postgresql.org/docs/current/sql-createview.html)는 [실시간 시계](https://www.postgresql.org/docs/current/functions-datetime.html)와 [해당 작업자의 세션 잠금](https://www.postgresql.org/docs/current/view-pg-locks.html)을 확인한다. [MySQL 뷰](https://dev.mysql.com/doc/refman/8.4/en/create-view.html)는 [SYSDATE](https://dev.mysql.com/doc/refman/8.4/en/date-and-time-functions.html)와 [잠금 소유 연결](https://dev.mysql.com/doc/refman/8.4/en/locking-functions.html)을 대조한다. MySQL은 UTC 세션과 행 단위 복제를 권장한다. `--sysdate-is-now`를 사용하면 갱신을 시작하지 않는다. 작업자와 DB의 시계 차이가 500ms 이상이면 갱신에 실패한다.
- 같은 DB 서버에 작업자와 클라이언트가 연결되어야 한다. 각 세션은 같은 백엔드에 고정한다. 연결을 공유하거나 요청별로 백엔드를 바꾸는 풀과 읽기 복제본은 지원하지 않는다. 짧은 트랜잭션을 사용한다. 이전 스냅샷을 계속 사용하는 트랜잭션은 정상 계정이라도 유효기간이 지나면 행이 보이지 않을 수 있다.
- `published`는 작업자가 DB에 권한 상태를 쓰고 결과를 대조했다는 뜻이다. 다음 요청에서 이전 발행을 확인하고 현장 서명 보고서로 전달한다. `onboard connections --history`의 `database_window_reports`는 최근 유효한 보고가 있는 DB 수다. 여러 계획이 있으면 DB별 마지막 확인만 표시한다. `sql_window`의 `hidden`, `read_only`, `editable`은 해당 계획의 계정 수다. `database_checked`와 `--require-gates`는 개별 앱 검사 기록을 따로 요구한다.
- `unavailable` 또는 보고 누락 시에는 DB와 현장의 인증서·명부·유효 시각·권한·중복 작업자를 확인한다. 갱신 실패 시 연결을 닫고 자동 재시도한다. 설정·인증서 파일을 바꾸면 다시 검토하고 재시작한다. 계정이나 DB 세대 교체 시 기존 권한을 먼저 회수한다.

시험용 계정 `di_east`의 예시다. 실제 수정은 승인받은 범위에서만 수행한다.

```sql
SELECT id, amount FROM di_east WHERE id = 1;
UPDATE di_east_edit SET amount = 43 WHERE id = 1;
```

## 실제 확인한 범위

[격리 시험 결과](../benchmarks/results/database-views.json)에서 실제 `psql`과 `mysql`로 가입·조회·수정·권한 회수를 확인했다. 모의 감사 신호와 독립 네트워크 신호를 결합한 뒤 기존 트랜잭션의 조회 결과가 0행이었고 다른 계정은 계속 읽고 수정했다. 별도 연결로 저장한 값을 확인했다. 승인·시범 관찰과 위험 자료는 합성했다.

추가 JDBC 시험은 독립된 [Java 클라이언트](../scripts/DatabaseViewClient.java)가 두 연결에서 같은 준비 문장을 재사용한다. [PostgreSQL JDBC](https://jdbc.postgresql.org/documentation/ssl/) 42.7.15와 [MySQL Connector/J](https://dev.mysql.com/doc/connector-j/en/connector-j-connp-props-security.html) 26.10.0에서 서버 인증을 켜고, 갱신 전·후와 만료 후의 조회 및 수정 행 수를 확인한다. Java 앱에는 Dynamic Immunity 라이브러리를 설치하지 않는다. JDK 21과 두 드라이버를 준비한 뒤 아래 명령에 `--jdbc JAR_DIRECTORY`를 추가한다. [CI 설정](../.github/workflows/ci.yml)의 파일명과 시험 코드에 고정한 SHA-256을 사용한다. 표의 지연 수치는 별도의 드라이버 측정값이다.

| macOS arm64, 1행 조회 각 301회 | 원본 중앙값 | 보호 뷰 중앙값 | 원본 p95 | 보호 뷰 p95 |
|---|---:|---:|---:|---:|
| PostgreSQL 18.7 | 44.75µs | 77.42µs | 55.88µs | 85.54µs |
| MySQL 8.4.13 | 68.67µs | 97.92µs | 96.83µs | 127.83µs |

지연은 기존 TLS 연결 두 개에서 DB 드라이버로 교대로 측정했다. 로그인과 권한 갱신, 원격망과 동시 부하는 제외했다. 재현에는 [기본 DB 시험 도구](databases.ko.md#검증한-환경)와 제품별 클라이언트가 필요하다.

```bash
python scripts/database_views_lab.py --postgres-bin /path/to/postgresql/bin \
  --mysql-base /path/to/mysql --rounds 301
```

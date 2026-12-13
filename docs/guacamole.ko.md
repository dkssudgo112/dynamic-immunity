# Apache Guacamole 원격 데스크톱 자동 등록과 접속 검사

[English](guacamole.md) · [현장 구성](managed-gates.ko.md) · [실제 VNC 시험 결과](../benchmarks/results/desktop-lab.json) · [시험 코드](../scripts/desktop_lab.py)

`immunity onboard`에서 **11번**을 선택한다. 한 번 승인한 PostgreSQL 또는 MySQL의 Guacamole JDBC 명부에서 새 연결을 찾는다. 직접 접속 검사에는 [Guacamole 1.6.0](https://guacamole.apache.org/releases/1.6.0/) 전용 브로커와 별도 현장 검사기가 필요하다. 대상 데스크톱마다 에이전트나 인증서를 설치할 필요가 없다.

| 지표 | 확인할 수 있는 사실 |
|---|---|
| `desktops` | 수집기가 읽은 연결 정의 수 |
| `desktops_checked` | 최근 현장 권한 검사 확인서가 있는 대상 수. 거부된 검사도 포함 |
| `desktops_opened` | 최근 브로커가 터널 개설을 확인한 대상 수 |
| `systems[].gate` | 해당 대상의 검사 수, 거부 수, 정책 버전 |
| `systems[].desktop.openings` | 같은 세대와 정책에서 확인한 개설 누계. 최근 기록이 있을 때만 표시 |

## 1. 변경 없이 명부 확인하기

관리자가 허가한 JDBC 데이터베이스 한 곳에서 `guacamole_connection` 테이블의 `connection_id`, `parent_id`, `protocol`, `connection_name` 네 열만 조회할 권한을 별도 읽기 계정에 부여한다. PostgreSQL은 `public` 스키마를 쓴다. 계정명과 비밀번호는 아래 환경변수에 비밀 관리자로 주입한다. 마법사에는 변수 이름만 입력한다. MySQL 사용 시 `--driver mysql`을 선택한다.

```bash
python -m pip install '.[databases]'
immunity onboard guacamole-config office desks .immunity/vdi-observe \
  --driver postgresql --host db.example.invalid --catalog guacamole_db \
  --ca database-ca.pem --username-env DI_PRODUCT_DESKTOP_USER --key-env DI_PRODUCT_DESKTOP_KEY
```

서버 이름과 대조할 CA를 새 폴더의 `database-ca.pem`에 둔다. 아래 마지막 명령은 중지할 때까지 반복한다.

```bash
immunity onboard guacamole-check .immunity/vdi-observe/inventory.json
immunity --home .immunity/observer onboard connect .immunity/vdi-observe/inventory.json --interval 10
```

목록 한도는 4,096건이다. 중복 ID, 지원하지 않는 프로토콜, 읽기 실패, 전체 명부가 갑자기 사라지는 경우 이전 목록을 보존하고 해당 목록에서 작업을 허용할 대상은 비운다. 조회 권한이 일부만 남으면 누락된 대상을 삭제로 해석할 수 있다. 관리자 화면과 대조한다.

네 열 중 하나라도 바뀌면 새 대상으로 등록한다. 주소, 비밀번호, 접속 매개변수와 화면은 수집하지 않는다. **같은 연결 정의의 목적지만 변경하면 수집기가 구분할 수 없다.** 대상 변경 권한은 별도로 통제하고 새 연결 ID를 발급한다. RDP, SSH, VNC, Telnet, Kubernetes 연결 정의를 인식한다. 실제 화면 전송까지 확인한 프로토콜은 VNC다.

## 2. 전용 브로커에서 시범 적용하기

전용 브로커는 승인한 JDBC 제공자 한 곳의 직접 연결만 처리한다. 이 확장은 그룹을 통한 부하 분산, 기존 터널 참여, 공유와 다른 제공자의 연결을 거부한다. 해당 업무가 필요한 브로커에는 먼저 조회만 적용한다. 운영자에게는 별도 복구 경로가 필요하다.

```bash
immunity onboard guacamole-config office desks .immunity/vdi-guard \
  --driver postgresql --host db.example.invalid --catalog guacamole_db \
  --ca database-ca.pem --username-env DI_PRODUCT_DESKTOP_USER --key-env DI_PRODUCT_DESKTOP_KEY \
  --dedicated-broker --client-cert broker.pem --node office --channel desktops --zone workspace \
  --tls-dir /etc/dynamic-immunity/desktop --endpoint https://gate.example.invalid:9443
```

`broker.pem`은 승인된 클라이언트 인증서 한 장이다. 전용 CA와 현장의 접미사에 속하는 DNS SAN 하나를 사용한다. 중앙에 터널 개설 사실을 공유하려면 별도 승인 후 초안을 만들 때 `--share-sessions`를 추가한다. 기본은 현장 처리다.

1. 새 폴더에 DB 서버 CA와 공식 WAR 파일을 둔다. 조직, 명부 서버, 인증서 지문, 현장 주소와 채널을 검토한 후 출력된 `digest`를 `REVIEWED_DIGEST`에 지정한다. JDK 11 이상이 필요하며 시험에는 JDK 21을 사용했다. 빌드는 고정한 WAR 해시를 대조하고 공식 API를 참조해 [확장 소스](../src/dynamic_immunity/onboarding/Admission.java)를 컴파일한다. 생성된 JAR에는 배포 설정이 포함된다. 개인키는 별도로 둔다.

```bash
cd .immunity/vdi-guard
immunity onboard guacamole-check inventory.json
immunity onboard guacamole-build inventory.json guacamole-1.6.0.war immunity.jar \
  --sha256 "$REVIEWED_DIGEST"
immunity onboard fleet-config inventory.json collector.json --site office=desktops --guard office
```

2. [현장 설치 안내](managed-gates.ko.md)에 따라 키를 분리하고 `inventory.json` 최상위에 `"forward":"collector.json"`을 추가한다. 검토한 `site.json`과 서명한 현장 정책에 `vdi.connect`를 포함한다. `immunity --home OBSERVER onboard connect inventory.json --interval 10 --require-gates`와 `fleet-gate-config`, `fleet-serve`는 각각 수집기와 현장에서 실행한다. 독립 센서는 별도 인증서와 출처를 사용한다. `guacamole.member_id(connection_id, parent_id, protocol, connection_name)`가 돌려주는 키로 대상과 정확한 JDBC 사용자 ID를 대조한다. 같은 사용자의 다른 대상은 독립적으로 평가한다.
3. 브로커의 `--tls-dir`에 `client.pem`, 소유자만 읽을 수 있는 암호화하지 않은 PKCS#8 `client.key`와 `site-ca.pem`을 둔다. 관리자 관리 경로에서 브로커만 읽도록 제한한다. 인증서 교체 시 지문과 JAR, 현장 설정을 함께 갱신한다.
4. 관리자가 [확장 설치 방식](https://guacamole.apache.org/doc/gug/guacamole-ext.html)에 따라 시범 브로커의 `GUACAMOLE_HOME/extensions`에 검토한 JAR을 둔다. [확장 순서](https://guacamole.apache.org/doc/gug/configuring-guacamole.html)는 `extension-priority: dynamic-immunity, *`로 시험했다. 웹 앱을 재시작하고 확장 로드 로그와 실제 검사 확인서를 검증한다. JAR이 없거나 로드에 실패하면 원래 브로커가 그대로 동작할 수 있다. 허용·거부 시험 전에 업무 요청을 보내지 않는다.
5. 중계 중단, 목록 만료와 잘못된 인증서는 신규 접속을 거부한다. 되돌리려면 새 접속을 멈추고 시범 적용 전 구성으로 복구한다. 추가한 JAR을 철회하고 웹 앱 재시작 후 기존 권한을 확인한다. 구성이 바뀌지 않은 상태에서 새 데스크톱만 추가할 때는 웹 앱을 다시 시작하지 않는다.

## 3. 권한 결정과 학습 자료

[사용자 문맥](https://guacamole.apache.org/doc/guacamole-ext/org/apache/guacamole/net/auth/DelegatingUserContext.html)과 [연결 객체](https://guacamole.apache.org/doc/guacamole-ext/org/apache/guacamole/net/auth/DelegatingConnection.html)를 감싸서 원래 로그인과 권한을 유지한다. 브로커가 현장에 전달하는 계정 ID는 가역 인코딩이며 상호 TLS로 보호한다. 현장은 인증서 지문, 배포 설정, 사용자, 명부와 정책을 대조한다. 허용 시 실제 연결을 시도하고, 터널을 사용자에게 넘기기 전에 같은 사용자·대상·정책으로 한 번 더 확인한다. 유효 시간은 최대 15초이며 남은 명부 기한을 넘지 않는다. 두 번째 검사에서 거부하면 이미 연결을 시도한 터널을 닫는다.

`vdi.new_session`은 브로커의 터널 개설을 뜻한다. 사용자 화면 수신이나 업무 완료, 공격 여부는 별도 증거가 필요하다. 이미 전달한 세션은 자동 종료하지 않는다. [세션 대응](sessions.ko.md)에는 별도 승인과 제품 연동이 필요하다. 직접 RDP·SSH와 다른 게이트웨이는 이 검사 범위 밖이다.

`immunity --home OBSERVER onboard connections --history`에서 확인한다. 공유를 승인한 경우 `desktop_emitted`는 이번 주기에 중앙 전달 파일에 동기화한 건수다. `desktop_pending`, `desktop_delivery_errors`와 `guards[].desktop_feedback.lost`를 함께 본다. 현장별 큐 한도는 4,096건, 한 번에 최대 128건, 유효 기간은 5분이다. 중앙에서는 `connections/central.jsonl`을 별도로 읽는다. 가명 자료를 학습 정답이나 배포 승인으로 취급하지 않는다.

## 4. 재현하기

[Linux CI](../.github/workflows/ci.yml)의 `remote-desktops` 작업에는 JDK, 두 DB의 실행 파일, VNC와 Guacamole 빌드 의존성이 필요하다. 해당 환경에서 일반 사용자로 저장소 루트에서 실행한다.

```bash
python -m pip install '.[databases]'
bash .github/desktop-lab.sh
```

실제 Tomcat, Guacamole, 두 JDBC 제공자, guacd와 메모리에 그린 VNC 화면을 루프백에서 실행한다. [로컬 반복 시험](../benchmarks/results/desktop-lab.json)은 제공자별 3회다. 허용된 36건은 화면 크기와 이미지 전송을 확인했다. 위험 신호에 의해 거부한 18건은 화면 서버의 접속 수가 늘지 않았다. 네트워크 경보와 승인, 시범 관찰 시간은 시험용이다. 측정 시간은 HTTP 터널 개설 응답까지이며 화면 확인은 그 뒤에 수행했다.

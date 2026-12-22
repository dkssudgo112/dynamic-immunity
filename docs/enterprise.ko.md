# 기업 인프라에서 방어 정책을 학습하고 실행하는 방법

[객체별 권한 검사와 기발급 자격증명 회수](object-access.ko.md)에서 앱 내부 연동, 기존 제품 훅과 독립 검증·관리자 승인 절차를 설명한다.

[장기 침투 징후와 현장 보호](persistence.ko.md)에서 30~365일 관찰과 현재 상태 대조를 설정할 수 있다.

[백업 저장소와 복구 작업 연결](recovery.ko.md)에서 Restic 표본 검증, 승인한 시점의 파일 복원, Velero 실행 결과 감시를 설정한다. 저장소의 불변성, 운영 데이터 교체와 서비스 전환은 독립적으로 관리한다.

이미 열린 로그인이나 데스크톱은 [세션 조회와 승인 후 조치](sessions.ko.md)를 참고한다. 중앙 학습용 수집기와 현장의 조치 작업자는 각각 다른 수신자에게 증거를 서명한다. 세션 존재만으로는 제한을 만들 수 없다.

VDI의 계정 위험 신호, 같은 사용자의 이례적인 네트워크 접속, 호스트 경보가 몇 분 안에 들어왔다고 하자. 각각은 출장, 배포, 정상 관리 작업에서도 볼 수 있다. 담당자가 과거 사례에서 세 신호가 함께 나타난 경우와 정상 사례를 구별해 두면 학습기가 이 조합을 새로운 조건으로 제안한다. 독립적인 검증과 단계적 배포까지 통과한 뒤 같은 조건이 다시 성립하면 현장 노드가 해당 계정의 데이터 반출, 코드 푸시, 해당 VDI 세션 이용 등을 한시적으로 거부할 수 있다. 사용자가 다른 경우나 근거가 모자란 경우에는 추측으로 묶지 않는다.

이 경로는 **명시적으로 연결한 시스템에서만** 동작한다. 로그를 읽는 권한, 요청을 거부할 권한, 진행 중인 작업을 중단시킬 권한은 각각 다르다. 기록이 남지 않는 행위, 검사 지점을 거치지 않는 직접 접속, 이미 반출된 데이터까지 보호할 수는 없다. 특정 기업의 실제 침해 경로나 이 도구가 막았을지에 관한 결론은 내리지 않았다.

[실행 예제](../scripts/enterprise_lab.py) · [독립 실행 평가](../benchmarks/results/enterprise.json) · [테스트](../tests/test_control.py) · [English](enterprise.md)

## 바로 재현하기

내장 어댑터가 없는 시스템은 [등록과 새 어댑터 생성](onboarding.ko.md)부터 시작할 수 있다. 제품 단위로 실행 전 검사를 붙이고, 검증한 제한 조건과 일치한 작업을 중앙의 여러 영역을 연결하는 근거로 전달할 수 있다.

저장소 루트에서 Python 3.10 이상으로 실행한다. 첫 명령은 외부 통신, 계정, 운영 DB가 필요 없다. 뒤의 두 명령에는 Ed25519와 `ssh-keygen -Y sign/verify`를 지원하는 OpenSSH가 필요하다. Windows에서는 Program Files 아래 Git for Windows에 포함된 OpenSSH를 먼저 찾는다.

```bash
PYTHONPATH=src python -m dynamic_immunity arena --surface enterprise --seed 1
PYTHONPATH=src python scripts/enterprise_lab.py
PYTHONPATH=src python benchmarks/enterprise.py --seeds 20 --calls 10000
```

두 번째 명령은 임시 디렉터리에서 다섯 역할의 키와 중앙·시범·일반 노드 저장소를 만든다. CLI 프로세스를 매 단계 다시 실행해 7개 사건의 수집·판정·학습부터 승인, 시범 배포, 31초간 실제 대기, 일반 노드 설치와 복구를 확인한다. 합성 검토자가 이 실험 안에서만 승인한다. 끝나면 키와 저장소를 지운다. 운영에서는 역할별 계정과 키 보관 장소를 나눠야 한다.

## 어떻게 연결되는가

```mermaid
flowchart LR
    R["제품 로그와 탐지기"] --> S["현장 수집기<br/>허용 필드와 가명 처리"]
    S -->|"중앙 수신자 전용 서명"| C["중앙 Defender<br/>사건 연결과 담당자 판정"]
    S -->|"노드별 별도 서명"| N["현장 노드<br/>시간 제한과 대상 제한"]
    C --> L["학습기와 연구 절차"]
    A["격리된 Arena"] --> L
    L --> V["후보 검증<br/>독립 데이터와 서명"]
    V --> H["채널 승인과 별도 승인 서명"]
    H --> P["배포 서명"]
    P --> T["시범 노드"]
    T -->|"관찰 결과 서명"| F["일반 노드 배포 서명"]
    F --> N
    N --> G["로컬 검사 · OPA · 제품 연동"]
    B["독립 복구 권한"] --> G
    G -->|"업무 상태와 회귀 판정"| N
```

[NIST SP 800-207](https://csrc.nist.gov/pubs/sp/800/207/final)의 정책 판단과 실행 지점 분리, [SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final)의 대응과 지속적 개선을 참조했다. 이 구현에 대한 인증이나 외부 감사를 의미하지 않는다.

1. **수집기**는 소스별로 정한 이벤트만 매핑한다. 원본 메시지, 명령행, 사용자명, SQL, 요청 본문, 경로는 전달하지 않는다. 승인된 식별자를 조직·종류별 HMAC으로 가명화한다. 같은 조직과 같은 식별자 종류에서 값이 같아야 연결된다. 별칭을 쓰면 디렉터리 이름과 제품별 계정을 현장에서 같은 값으로 바꿀 수 있다. 가명도 추적 가능한 보안 자료이므로 접근과 보존 기한을 관리한다.
2. **독립 수신자**마다 별도 채널로 서명된 JSON 한 줄을 보낸다. 중앙에 원본을 보내 다시 노드로 중계하는 방식은 사용하지 않는다. 중앙이 꺼져도 수집기에서 현장으로 가는 경로가 살아 있으면 새 제한을 발동한다. 그 경로도 끊기면 기존 제한은 기한까지 유지되고 새 사실은 알 수 없다.
3. **상관분석기**는 최근 300초의 근거를 같은 조직 안에서 찾는다. 서로 다른 계정을 공용 장비 이름만으로 합치지 않는다. 계정 없는 기록은 세션·장비의 소유관계가 유일할 때 연결한다. 상충하는 소유자, 32개를 넘는 조회 키 또는 256건 초과의 연결 기록은 제한을 확대하는 근거로 쓰지 않는다. 같은 출처의 반복만으로는 두 영역·두 신뢰 구역 조건을 채울 수 없다. 시각이 5초 넘게 미래인 기록과 300초 이상 지난 기록을 거부한다. 최근 원본 가명 이벤트는 10분, 사건과 현장 감사 이력은 90일간 유지하고 처리 주기에 정리한다. 외부 입력 파일은 별도 순환이 필요하다.
4. **기존 Defender**는 활성화된 경우 기본 5초 주기로 사건을 묶고 [알림 채널](channels.md)로 검토를 요청한다. 채널별 발송·승인 권한 설정이 적용된다. 담당자가 `normal` 또는 `incident`로 확정한 사건만 학습한다. 자동 관측은 공격이라는 정답으로 쓰지 않는다. 이미 판정된 사건은 변경하지 않는다.
5. **실행 노드**는 독립적인 자격 증명으로 원본 센서의 증거를 다시 확인한다. 검증된 정책을 SQLite에 보관하고 재시작·교체 시 서명을 확인한다. 매 작업은 중앙·LLM 호출 없이 기한과 대상만 확인한다. 결과 `pass`는 원래 제품의 인증과 인가를 계속하라는 뜻이다. `deny`만 추가할 수 있다. 실제 작업의 허용과 사용자 인증은 원래 제품이 맡는다.

## 제품별 연동 범위

아래 열은 이 저장소가 제공하는 입력 변환과 실제 실행 지점을 구분한다. 제품별 이벤트 이름·필드·판정은 설치한 버전과 현장 의미에 맞게 매핑한다. 표준 입력을 받는다고 해당 제품의 모든 기능을 자동으로 제어할 수 있는 것은 아니다.

| 영역 | 수집할 수 있는 근거 | 실제 차단 지점과 남은 연동 |
|---|---|---|
| 웹·API | `modsecurity`의 규칙 ID와 신뢰한 시각·주체, `json` | 기존 프록시·WAF에 [nginx auth_request](https://nginx.org/en/docs/http/ngx_http_auth_request_module.html) 검사 추가. 실제 nginx에서 검증. [Envoy 외부 인가](mesh.ko.md)에서 상호 TLS를 사용하는 HTTP 요청과 TCP 연결을 검사한다 |
| 장기 TCP 세션 | 서명 명부, 상호 TLS와 독립 센서 | [클라이언트 자동 등록과 세션 철회](stream-access.ko.md). PostgreSQL·MySQL·Redis·Valkey·Memcached는 [명령별 검사](stream-commands.ko.md)를 선택할 수 있다. 제품 내부 권한을 유지한다 |
| AI 도구·MCP | 위반 및 도구 변경을 `json`으로 정규화 | 기존 Python 엔진의 `agent.control_client`가 일반 도구와 MCP 권한을 검사. Claude 훅과 MCP 프록시에서 테스트 |
| VDI | [Guacamole 연결 명부와 터널 개설 신호](guacamole.ko.md), [Azure Virtual Desktop WVDConnections](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/wvdconnections) 형식의 `avd` | 전용 Guacamole 브로커에서 직접 연결 전에 검사한다. Azure와 기타 제품의 실행 전 검사는 별도로 연동한다. [기존 세션 종료 절차](sessions.ko.md)는 별도 승인을 받는다 |
| IAM·PAM | `aws-iam`, `ocsf`, 인증 시스템이 제공한 `json` | 로그인·권한 부여·특권 사용 전 검사. 기존 세션을 끝내려면 해당 제품의 관리 연동이 필요 |
| 호스트·OS | [Falco JSON](https://falco.org/docs/concepts/outputs/channels/), [Tetragon 정책 이벤트](https://tetragon.io/docs/concepts/tracing-policy/), EDR 변환기 | 프로세스·파일·시스템 콜·송신 제한은 현장 EDR 또는 커널 정책 실행기가 담당. 이 패키지가 커널을 변경하지 않음 |
| 네트워크 | [Suricata EVE](https://docs.suricata.io/en/latest/output/eve/eve-json-format.html)의 경보 ID, IDS·IPS 입력 | 방화벽·프록시의 정책 검사나 임대 적용 드라이버 필요. 연결 ID와 기업 계정을 신뢰할 수 있게 매핑해야 함 |
| 데이터베이스 | [PostgreSQL·MySQL 목록과 통계](databases.ko.md), [PostgreSQL jsonlog](https://www.postgresql.org/docs/current/runtime-config-logging.html)와 [pgAudit](https://github.com/pgaudit/pgaudit/blob/main/README.md) | SQLite·SQLAlchemy 실행 검사와 [직접 접속용 DB 뷰](database-views.ko.md) 검증. 원본 테이블에 남아 있는 별도 권한은 DBA가 정리해야 함 |
| 가상화 | [libvirt VM 자동 등록](virtualization.ko.md)과 [vSphere 이벤트](https://developer.broadcom.com/xapis/vsphere-web-services-api/latest/vim.event.Event.html)의 종류·사용자·호스트를 매핑한 `vsphere` | Linux QEMU에서는 polkit이 호출하는 선택 권한을 검사한다. vSphere는 별도의 관리 계층 연동이 필요하다 |
| Gerrit·Git | [stream-events](https://gerrit-review.googlesource.com/Documentation/cmd-stream-events.html)의 ref, 변경 제출·병합 이벤트 | [동기식 hooks 플러그인](https://gerrit.googlesource.com/plugins/hooks/+/refs/heads/master/src/main/resources/Documentation/hooks.md)의 `ref-update`나 `commit-received`에서 SSH·HTTP 푸시를 검사. 로컬 Git 수신 훅과 인자 처리 검증. 읽기·병합·권한·플러그인·삭제는 각각 서버 내부 인가 훅이 필요 |
| Jenkins | [Audit Trail](https://plugins.jenkins.io/audit-trail/)이나 플러그인의 출력을 `event/timestamp/user` 형태로 변환 | 빌드·설정·배포·자격 증명 접근 전 필수 검사. 개발자가 바꿀 수 없는 [신뢰된 공통 라이브러리](https://www.jenkins.io/doc/book/pipeline/shared-libraries/)나 관리자 플러그인에 연결 |
| 클라우드 | [CloudTrail 개별 레코드](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html)를 `cloudtrail`, `aws-iam`, `aws-backup`으로 구분 | 관리 API 앞에서 권한 검사. 감사 이벤트만으로 다른 경로의 관리 호출을 차단하지 못함 |
| 백업·재해복구 | `aws-backup`, 제품별 `json`과 [OCSF](https://ocsf.io/) 일부 필드 | 연결된 검사 지점에서 삭제·보존 기간 변경을 항상 거부하고 복구는 독립 서명 필요. 저장소 자체의 불변성은 [Vault Lock](https://docs.aws.amazon.com/aws-backup/latest/devguide/vault-lock.html) 등 별도 통제로 확보 |
| ERP·파일 서버 등 추가 제품 | `json` 또는 `ocsf`, `service` 영역 | 제품마다 별도 노드와 클라이언트 권한을 정의하고 `service.access/read/write/admin/export`에 연결. 제품별 명칭이 같아도 별도 주체·범위로 분리 |

[자산 목록 자동 연결](inventory.ko.md)은 [28가지 필드 맵](../src/dynamic_immunity/control/adapters.py)과 검토 사례에서 생성한 어댑터를 사용한다. [제품별 실험](inventory-labs.md)에서는 로컬 인프라 10개 영역의 관찰과 Jenkins·Gerrit의 실제 작업 검사를 확인했다. [신호와 작업 전체 목록](../src/dynamic_immunity/control/model.py)에는 15개 명시 영역과 일반 제품 영역을 합쳐 작업 53개가 정의돼 있다. 46개 작업은 합성 업무와 생성한 SDK로 검증했고 7개는 불변성·복구 절차를 위해 일반 어댑터에서 제외했다.

## 학습기, 하네스와 배포 조건

- **스스로 개선하는 부분**은 [모델이 작성한 학습기와 다음 연구 절차](hyperagents.ko.md)다. 기존 `learn`은 확정된 양성과 정상의 신호 집합을 정수 마스크로 받아 새 조합을 계산한다. `revise`는 이전 실험들의 점수로 다음 부모와 연구 방향을 정한다. 기존 Defender의 `research` 역할에 OpenAI 또는 Anthropic API를 명시적으로 연결하면 정해진 예산 안에서 두 함수의 새 코드가 실험된다. 새 프로그램은 파일·네트워크·프로세스 접근 없는 [제한된 해석기](../src/dynamic_immunity/immune/program.py)와 여러 평가를 통과해야 한다. 현장 이벤트나 식별자를 모델에 보내지 않는다. 이번 벤치마크는 저장소에 이미 검증돼 있던 모델 작성 학습기를 사용했다. 실행 중 새 유료 API 호출은 필요 없다.
- **공격이 없는 동안**에는 중앙 기능과 학습을 켠 경우 기본 6시간마다 현재 학습기로 6개 업무군을 연습한다. 개발용 사례에서 많이 놓친 업무군을 먼저 연습하고 정상 대조군과 새 검증군을 통과한 조합을 다음 라운드에 넘긴다. 최근 120회 결과가 별도 보관된다. `exercise_seconds: 0`으로 끌 수 있다. 상대 역할은 실행 불가능한 라벨 자료에서 약한 업무군을 골라 반복한다. 새로운 실제 공격이나 침투 경로를 실행하지 않는다. 연습만으로 운영 정책을 승격할 수 없다.
- **현장 학습**은 `control label`로 확정한 서로 다른 주체의 최근 사례 최대 80개에서 시작한다. 정상과 사고 각각 최소 3건이 필요하고, 각 집단에서 가장 최근 1건씩은 후보 선택이 끝날 때까지 제외한다. 학습기와 독립 표본의 공통점을 찾는 대체 알고리즘을 함께 평가한다. 같은 조건을 지지하는 양성이 2건 이상이어야 한다. 조건에 포함된 각 신호 하나가 빠지면 정상인 대조 사례도 필요하다. 정상과 충돌하거나 최종 평가에서 누락이 생기면 배포 후보가 되지 않는다. 최종 평가를 마친 같은 데이터 묶음을 다시 최적화하지 않는다.
- **정책 언어**는 2∼6개 신호의 AND 조건을 최대 16개까지 OR로 묶는다. 각 조건은 2개 이상의 영역을 포함한다. 적용 대상 목록과 유효 시간은 운영자가 정한다. 기본 제한은 120초, 정책 문법상 15∼900초, 현장 기본 상한은 300초다. 실행 시에도 서로 다른 신뢰 구역이 필요하다. 정책에는 셸 명령, 외부 URL, 관리 권한, 임의의 실행 코드가 들어가지 않는다. 기존 정책에 대한 일반 교체에서는 이전 조건과 대상을 유지하고 유효 시간을 줄일 수 없다. 조건 하나를 추가하면 정책의 대상 목록 전체에 적용되므로 서로 다른 범위는 별도 승인과 노드로 나눈다.
- **독립 심사**는 학습에 사용한 사례 ID와 주체 해시가 겹치지 않는 평가 파일을 사용한다. 양성·정상 각각 최소 2건, 각 분기별 양성 2건과 신호별 정상 대조가 있어야 한다. 정상 오탐·미탐이 0이고 이전 정책보다 탐지 수가 늘어야 한다. 선언된 라벨과 출처의 실제 독립성은 검증자가 확인해야 한다. 해시만으로 라벨의 사실 여부를 입증할 수 없다.
- **배포**는 [OpenSSH 분리 서명](https://man.openbsd.org/ssh-keygen)을 사용한다. 검증·승인·배포·시범 관찰·복구의 공개키는 모두 달라야 한다. 채널에서 승인만 누르면 별도 승인 서명을 기다린다. 최초 검증 후 24시간 안에 설치해야 한다. 시범 노드는 최소 2회 정상 판정을 받고 첫 성공 이후 기본 60초 이상 관찰해야 한다. 최저 30초이며 마지막 시범 증거의 유효 시간은 300초다. 서명된 일반 배포물이 다른 노드에 전달되어야 전파된다. 전송은 운영자가 관리하는 파일 배포나 메시지 시스템이 맡는다.
- **현장 안전장치**는 기존 정상 정책 한 단계와 역행 방지용 최고 버전을 저장한다. 새 정책이 오탐, 미탐, 서비스 이상을 보이면 해당 버전의 제한을 제거하고 직전 정상 상태로 되돌린다. 최초 정책이면 기본 상태로 돌아간다. 이전 정책까지 연쇄 철회하지 않는다. 실패 버전은 재설치할 수 없다. 새 서명 버전의 `parent`는 실제 현장에 남은 정책의 다이제스트와 일치해야 한다. 운영자가 `prior`와 `revision`을 배포 결과에 맞춰 갱신해야 한다. 서로 다른 이력이 있는 노드는 별도로 심사한다.
- **실시간 효과**는 센서 지연, 수신 주기, 제품의 다음 검사 시점에 좌우된다. 검증된 명령을 미리 준비해 두므로 새 LLM 응답을 기다리지 않는다. 기본 노드 폴링은 1초이고 한 번에 최대 256건을 처리한다. 현장 기본 상한은 가명 주체 512개다. 초과분은 미적용으로 기록한다. 제한 시간은 근거 시각으로부터 계산한다. 외부 드라이버는 중앙 연결이 끊겨도 자체적으로 만료시켜야 한다.

## 설치와 데이터 계약

권한별로 별도 사용자·저장소를 마련한다. 중앙과 실행 노드의 `--home`을 공유하지 않는다. 구성 파일, 스풀, 정책 파일, 브리지 파일은 신뢰하는 서비스 계정만 변경할 수 있는 디렉터리에 둔다. 제품별 원본 인증은 수집기 앞에서 끝내야 한다. 아래는 한 수신자에 대한 축약 예제다. 실제 키 값은 환경 변수나 해당 프로세스에만 주입되는 비밀 저장소에 둔다.

```json
{
  "tenant": "example",
  "audience": "central",
  "identity_env": "DI_ORG_ID",
  "sources": {
    "workplace": {"format": "json", "domain": "vdi", "zone": "desktop",
                  "key_env": "DI_VDI_CENTRAL", "map": {"risk_confirmed": "vdi.risk"}},
    "gateway": {"format": "json", "domain": "network", "zone": "transport",
                "key_env": "DI_NET_CENTRAL", "map": {"rare_destination": "network.unusual"}},
    "endpoint": {"format": "falco", "domain": "host", "zone": "endpoint",
                 "key_env": "DI_HOST_CENTRAL", "map": {"Reviewed local alert": "host.process"}}
  },
  "targets": ["database.export", "gerrit.push", "host.egress", "vdi.session"],
  "ttl": 120
}
```

- 수집기에는 자신의 소스와 수신자만 준다. `identity_env`는 같은 조직의 수집기와 현장 노드에서 동일하게 유지하고, 원본을 처리하지 않는 중앙 수신자 설정에서는 제거한다. 각 키는 무작위 32바이트 이상을 안전하게 인코딩해 사용한다. 소스와 수신자 조합마다 새 서명 키를 사용한다. 같은 수신자 안의 중복 키를 거부한다. 서로 다른 설치 간 중복은 배포 시스템에서 검사해야 한다. HMAC을 검증할 수 있는 수신자는 해당 스트림을 서명할 수도 있다. 그래서 중앙 키로 현장 증거를 만들 수 없도록 분리해야 한다.
- 일반 입력은 `{"event":"risk_confirmed","time":1760000000,"actor":"account-1","session":"session-1","asset":"host-1"}` 형태다. 전송 시각은 실제 이벤트의 초 단위 UTC 시각을 써야 한다. `fields`에서 `event/time/actor/session/asset/id`의 원본 경로를 정한다. `milliseconds`와 `aliases`로 시간 단위와 주체 매핑을 조정한다. 예시 숫자는 형식 설명용이고 현재 시각으로 수집하면 오래된 자료로 거부된다. 사용자 입력에서 온 헤더와 표시 이름을 그대로 신뢰하지 않는다.
- `control --config FILE`은 별도 설정 파일을 읽는다. 중앙 상시 운영에는 같은 내용을 중앙 홈의 `config.json` 내 `control` 아래에 넣고 `enabled`를 `true`로, `spool`을 수신자 전용 JSONL 경로로 설정한 뒤 기존 Defender를 실행한다. `control tick`은 한 주기를 수동으로 실행한다. 줄 끝이 오지 않은 입력은 다음 회차에 읽고 서명 오류·기한 초과는 건너뛴다. 수집기 표준입력의 문법 오류는 비정상 종료하므로 수집 서비스에서 오류를 감시한다.
- 독립 서명자와 노드의 설정에는 `tenant`, `canary`, `keys`를 신뢰하는 경로로 배포한다. `keys`의 속성은 `validation`, `approval`, `publication`, `witness`, `recovery`다. 값은 주석을 제거한 `ssh-ed25519 공개키본문`이다. 서명을 검증하는 프로세스에는 공개키만 둔다. CLI의 승인 서명은 승인 내용을 확인할 수 있는 독립 운영자 환경과 승인 키를 사용한다. 중앙 DB 접근자가 승인 기록도 바꿀 수 있으므로 서명 담당자는 대상·조건·해시를 별도로 확인한다.
- 노드마다 `node`와 `audience`를 같은 고유 이름으로 설정하고 `targets`로 실행 가능한 작업을 제한한다. `sources`는 현장 전용 키를 사용한다. `max_subjects`, `max_ttl`, `soak_seconds`로 현장 한도를 정한다. 호스트 작업은 호스트 증거에 있는 장비, 세션 조치는 해당 영역의 세션, 나머지는 계정을 기준으로 한다. 필요한 주체가 없으면 해당 제한을 발급하지 않는다. 작업을 검사할 때 필수 주체가 없으면 오류로 거부한다.

### 운영자가 수행하는 순서

`immunity`는 설치된 CLI다. 아래에서 대문자로 적은 파일명과 식별자는 실제 값으로 대체한다. 각 줄은 그 역할의 전용 환경에서 실행한다. 한 호스트에 모든 개인키를 두지 않는다. `scripts/enterprise_lab.py`가 임시 환경에서 같은 순서를 실행하는 완전한 예다.

```bash
immunity control --config COLLECTOR.json collect workplace < events.jsonl > signed.jsonl
immunity --home CENTRAL control --config HUB.json ingest < signed.jsonl
immunity --home CENTRAL control --config HUB.json tick
immunity --home CENTRAL control --config HUB.json cases
immunity --home CENTRAL control --config HUB.json label CASE_ID normal
immunity --home CENTRAL control --config HUB.json label OTHER_CASE_ID incident
immunity --home CENTRAL control --config HUB.json learn
immunity --home CENTRAL control --config HUB.json candidate > candidate.json
```

수집 단계의 출력은 해당 수신자 전용이다. 여러 수신자에게 전달하려면 각각 별도로 서명한다. `ingest`는 256건 이하 일괄 입력을 모두 검증한 뒤 반영한다. 상시 입력은 `spool`을 쓴다. `cases`에는 식별자·시각·신호·구역 수를 표시한다. 독립 평가 파일과 현장 회귀 파일은 `[{"id":"review-1","owner":"subject-1","label":"normal","time":1760000000,"facts":["vdi.risk","host.process"]}, ...]` 형식의 JSON 배열이다. 점 세 개는 추가 행을 뜻한다. 검증용 주체는 실제 훈련 집합과 비교 가능한 동일한 식별 체계로 만들고, 훈련·검증·현장 점검을 시간과 담당자 기준으로 나눈다.

```bash
immunity control --config REVIEW.json validate candidate.json independent.json VALIDATION_KEY > validated.json
immunity --home CENTRAL control --config TRUST.json request validated.json
immunity --home CENTRAL approvals show ID
immunity --home CENTRAL approvals approve ID --by REVIEWER
immunity --home REVIEW_HOME control --config TRUST.json approve validated.json ID APPROVAL_KEY > approved.json
immunity control --config TRUST.json publish approved.json PUBLICATION_KEY > canary.json
immunity --home PILOT control --config PILOT.json install canary.json
immunity --home PILOT control --config PILOT.json probe checks.json
# Repeat after the configured observation period and check the live service independently.
immunity --home PILOT control --config PILOT.json probe checks.json
immunity --home PILOT control --config PILOT.json attest WITNESS_KEY > witness.json
immunity control --config TRUST.json publish approved.json PUBLICATION_KEY --proof witness.json > release.json
immunity --home SITE control --config SITE.json install release.json
immunity --home SITE control --config SITE.json serve --interval 1 --port 9192
```

`REVIEW_HOME`은 해당 승인 기록에 접근 가능한 검토자 전용 환경이다. 승인 요청을 보낸 홈의 승인 DB를 무결성을 확인한 스냅샷으로 공급하거나 독립 검토자가 해당 승인 저장소를 사용해야 한다. 승인 서명은 요청 식별자·내용 해시·기한과 일치해야 한다. 채널 승인과 로컬 승인은 같은 대기 기록에 적용된다. OpenSSH가 제공하는 서명 기능과 개인키 보관 정책을 적용한다. 개인키를 모델이나 워커에 전달하지 않는다.

### 지속 운영과 제품 통제

1. **파일 감시**를 사용하려면 사이트 설정에 `release_path`와 `probe_path`를 지정한다. 검증된 번들과 현장 회귀 자료를 각각 원자적으로 교체한다. 유효한 현장 회귀 자료가 없는 자동 설치는 거부한다. 설치 후 점검 자료가 누락되거나 손상되면 되돌린다. `health_path`를 설정하면 독립 감시자가 `{"node":"site","revision":1,"at":1760000000,"ok":true}`와 같은 상태를 계속 갱신해야 한다. 30초를 넘긴 상태나 실패는 이상으로 처리한다. 첫 10초는 초기화 유예가 있다. 상태 경로를 생략하면 라벨 회귀만 점검한다. 수동 설치만 한 경우에는 `probe`를 별도로 실행해야 한다. 장애를 알릴 때는 `probe checks.json --unhealthy`를 쓴다.
2. **진단과 관찰**에는 `control status`, `control history`, `control actions`를 쓴다. `control ack ID applied`는 제품이 실제로 확인한 후 기록한다. 적용 실패는 `failed`로 구분한다. 대기열은 확인 전의 활성 제한만 제공한다. 기한이 끝나거나 정책이 철회된 제한을 정리할 때는 전체 상태 동기화를 사용한다. 운영자 확정 탐지 시간은 기존 `outcomes` 측정에 따로 적힌다. 감지된 사건만으로 전체 미탐률을 추정할 수 없다.
3. **인증 지점**은 `control check operation.json`이나 `Node.check`를 호출한다. 요청 예는 `{"target":"gerrit.push","actor":"directory-id"}`다. 종료 코드 0에서만 본래 권한 검사를 계속한다. 1은 거부, 2는 오류다. Gerrit의 관리자가 소유한 동기 훅에서는 `immunity --home SITE control --config SITE.json gerrit -- "$@"`를 실행해 반환 코드를 보존한다. 서버가 전달한 `--uploader-username`만 사용한다. 클라이언트가 선언하는 Git 작성자 이름을 쓰지 않는다. 실제 설치에서는 플러그인의 실패·시간 초과 처리도 확인한다.
4. **앱과 관리 API**는 `clients`에 `{"DI_PRODUCT_KEY":["jenkins.deploy","database.export"]}`처럼 클라이언트 키별 검사 대상을 지정하고 로컬 HTTP 포트를 연다. `127.0.0.1`에서만 수신한다. `client.permits`는 임의 난수와 요청에 결합된 응답 서명을 확인하며, 실패 시 거부한다. 외부 사용자 입력이 작업명·인증 주체·포트·키를 결정하지 못하도록 한다.

```python
from dynamic_immunity.control.client import permits
from dynamic_immunity.control.gates import guarded_database

def may_deploy(authenticated_user):
    local = {"port": 9192, "key_env": "DI_PRODUCT_KEY"}
    return permits(local, "jenkins.deploy", actor=authenticated_user)

def open_reporting_db(site, path, authenticated_user):
    return guarded_database(site, path, authenticated_user)
```

`guarded_database`는 [SQLite authorizer](https://docs.python.org/3/library/sqlite3.html#sqlite3.Connection.set_authorizer)를 등록한 전용 연결이다. [CPython 3.10의 문장 캐시](https://github.com/python/cpython/blob/3.10/Modules/_sqlite/cache.c#L83-L85)는 크기를 0으로 설정해도 최소 5개를 유지한다. 그래서 연결과 커서의 각 실행 호출 전에 검사 함수를 다시 등록해 이전 판정을 재사용하지 않도록 한다. `database.read/write/admin`을 모두 등록해야 한다. 이미 실행 중인 쿼리·일괄 작업이나 다른 연결을 취소하지 않는다. 원본 DB 파일과 보호되지 않은 연결에 대한 접근은 운영체제에서 관리한다.

5. **도구와 MCP**는 기존 엔진의 `agent.control_client`에 `{"port":9192,"key_env":"DI_AGENT_KEY","actor":"service-id"}`를 설정한다. 사이트 `clients`에서 그 키에 `agent.tool`과 `mcp.call`을 등록한다. MCP 프록시는 자식 프로세스 환경에서 `key_env`로 지정한 변수를 제거한다. 다른 자격 증명은 상속될 수 있으므로 계정별로 프로세스를 분리하고 필요한 키만 주입한다. 기존 Python 에이전트의 `observe` 모드는 차단하지 않는다. 독립 사이트 서비스에 직접 연결한 다른 제품에는 그 설정이 적용되지 않는다.
6. **프록시**는 `/check`로 본문 없이 인증 서브요청을 보낸다. 인증이 끝난 프록시가 `X-DI-Key`, `X-DI-Target`, `X-DI-Actor` 및 필요한 경우 `X-DI-Session`, `X-DI-Asset`을 설정한다. 클라이언트가 보낸 동일 이름의 헤더는 폐기하고 비밀 헤더를 업스트림이나 로그로 복사하지 않는다. 코드 204에서만 원래 인가를 진행한다. 프록시와 현장 서비스가 신뢰하는 로컬 경계 안에서만 고정 키를 사용한다. HTTP를 지원하지 않는 제품은 자체 인가 훅이나 드라이버가 필요하다.
7. **OPA**는 `opa_path`로 주기적으로 내보내거나 `control opa site.tar.gz`로 [OPA v1 번들](https://www.openpolicyagent.org/docs/management-bundles)을 만든다. `control context operation.json`이 가명화한 입력으로 `data.dynamic_immunity.deny`를 평가하고 명시적인 `false`만 통과시킨다. 번들은 검증된 노드에서 생성하는 로컬 파생 파일이다. 내보낸 파일 자체의 OPA 원격 배포 서명은 별도로 설정해야 한다. 변조와 오래된 스냅샷 사용을 방지하려면 현장 파일 권한·갱신 감시·원자적 재로딩이 필요하다. OPA는 복구 권한을 부여하지 않는다.
8. **제품 드라이버**에는 `bridge_env`로 별도 키, `bridge_path`로 서명된 전체 제한 목록을 지정한다. 독립 프로세스의 [`bridge.reconcile`](../src/dynamic_immunity/control/bridge.py)은 서명·대상·조직·순번·만료·수량을 확인한 뒤 현장 `inventory`에서 허용한 핸들만 `replace(actions)`에 보낸다. 예를 들어 `{"actor":{"directory-id":"local-account"}}`가 매핑이다. 드라이버는 자체 관리 범위만 원자적으로 교체하고 빈 목록에서는 그 범위의 임시 제한을 제거해야 한다. 제품 고유의 기존 권한을 열어서는 안 된다. 드라이버는 절대 만료 시각을 자체 보장하고 동일 요청에 반복 적용할 수 있어야 한다. 제품이 확인한 뒤에만 `True`를 반환한다. 수량 기본 한도는 32건이며 입력 목록은 30초 이내에 수신한다. 실제 세션 종료나 방화벽 변경은 제품별 드라이버가 설치된 경우에만 일어난다.
9. **백업과 복구**에서 `backup.delete`, `backup.retention`, `recovery.delete`는 연결된 검사 지점에서 예외 없이 거부된다. `backup.restore`, `recovery.restore`, `recovery.failover`, `recovery.configure`에는 `actor`와 `asset`을 지정하고 독립 복구 담당자가 `control ticket operation.json RECOVERY_KEY`로 서명한다. 현장에서 `control check operation.json --ticket ticket.json`으로 한 번만 사용할 수 있다. 효력은 120초다. 별도 관리자 인증, 불변 저장소, 오프라인 사본, 정기 복원 훈련을 유지한다.


## 실험 결과를 읽는 법

[측정 코드](../benchmarks/enterprise.py)와 [집계 JSON](../benchmarks/results/enterprise.json)에 같은 조건을 기록했다. 시드 0∼19에서 각각 6개 업무군, 288개 시나리오를 실행해 총 5,760건이다. 비교 기준은 같은 모의 환경에서 교차 영역 학습 정책을 비운 경우다. 기존 개별 제품의 탐지율이나 상용 XDR과 비교한 수치는 아니다.

| 지표 | 교차 영역 정책 없음 | 여섯 차례 학습 후 |
|---|---:|---:|
| 합성 사건 탐지 | 0 / 2,880 | 2,160 / 2,880 (75%) |
| 후속 작업을 하나 이상 거부 | 0 / 2,880 | 2,007 / 2,880 (69.69%) |
| 정상 업무 중단 | 0 / 2,880 | 0 / 2,880 |
| 가상 영향 시스템 수 평균 | 3.833 | 2.413 |
| 가상 데이터 반출 방지 | 0 / 2,880 | 2,007 / 2,880 |
| 가상 백업 삭제 방지 | 2,880 / 2,880 | 2,880 / 2,880 |

탐지 10초, 탐지 후 대응 2초, 최초 관측부터 제한까지 12.25초는 각각 성공한 관측의 **가상 시간**에 대한 시드별 중앙값의 중앙값이다. 신호 간격 2∼6초, 수집 지연 0∼2초, 적용 지연 1∼4초를 모델링했다. 한 시드에서 36건은 입력 신호 누락·주체 불일치로 탐지되지 않는다. 전체 153건은 탐지했어도 제한이 늦었다. 후속 작업 중 하나라도 막았으면 대응 성공으로 센다. 모든 추가 피해가 사라졌다는 뜻은 아니다. 영향 범위는 최초 시스템 1개와 차단되지 않은 후속 작업의 서로 다른 영역 수를 합산한다. 백업 보존은 고정 거부 조건이 있는 모형의 결과다. 실제 저장소의 불변성·복구 가능성을 측정하지 않았다.

정상군과 사건군은 동일한 여섯 가지 모티프에서 만든다. 시험용 ID와 순서, 잡음, 시간은 달라도 실제 기업의 독립 표본이나 처음 보는 사건 유형이 아니다. 정상 2,880건에서 중단이 없었다는 결과를 운영 오탐률 0으로 해석할 수 없다. 현장에서는 미탐을 포함하는 독립 사건 대장, 평상시 업무 성공률, 실제 적용 영수증, 보존·복구 확인 자료를 별도로 대조한다.

**실제 실행 비용**은 macOS arm64, Python 3.14.2, 단일 워커와 임시 디스크 SQLite에서 측정했다. 임시 키 5개로 실제 서명한 뒤 중앙 저장소를 닫았다. 100회에 걸쳐 3건의 입력 정규화·인증·연결·제한 저장을 수행한 시간은 중앙값 0.954ms, p95 1.344ms, p99 20.195ms였다. 현장 노드를 다시 만들어 1만 건의 정상·제한 계정 판정을 번갈아 실행했고 중앙값 27.71µs, p95 31.04µs, p99 36.29µs였다. 예상과 다른 결정은 0건이었다. 수집기 전달, 폴링, HTTP, 실제 제품 적용 시간은 포함하지 않았다. 이 수치를 동시 사용자 처리량이나 전체 격리 시간으로 사용하지 않는다.

별도 [통합 테스트](../tests/test_control.py)에서 실제 nginx의 응답 전환, 로컬 Git 수신 거부와 만료 후 허용, 이미 열린 SQLite 연결의 반복 쿼리 거부, OPA v1의 8개 판정 일치, 에이전트 훅·MCP 검사, 승인서 변조·재사용 방지, 현장 장애 시 자동 복구를 확인했다. `IMMUNITY_NGINX`와 `IMMUNITY_OPA`로 설치 경로를 지정할 수 있다. 해당 실행 파일이 없는 환경은 각 테스트를 건너뛴다. 운영 서비스나 실제 고객 인프라에서의 시험은 포함하지 않았다.

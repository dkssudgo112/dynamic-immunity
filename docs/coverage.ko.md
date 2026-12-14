# 기업 시스템 연동 현황과 검증 범위

[온보딩](onboarding.ko.md) · [설치와 운영](enterprise.ko.md) · [제품별 시험 재현](inventory-labs.md) · [방어 진화](hyperagents.ko.md)

**관리 명부에 신규 자산이 올라오면 승인한 역할과 연결 방식에 따라 등록할 수 있다.** 수집기, 인증서, 접근 권한과 실제 업무가 통과할 검사 지점의 최초 설정은 필요하다. 지원 범위는 제품 이름과 업무 동작을 함께 봐야 한다. 예를 들어 Gerrit의 브랜치 삭제 거부를 확인했어도 프로젝트 권한 변경까지 검사한다는 뜻은 아니다.

## 전체 연동 지도

기본 엔진은 요청과 도구 호출을 실행 전에 판정한다. Defender는 사건과 정상 업무를 비교해 규칙을 제안한다. 웹과 에이전트 규칙은 재현 시험과 관찰을 거친다. 여러 시스템의 신호를 결합하는 기업용 정책은 검토자가 분류한 사례로 학습하고 독립 검증, 서명과 시범 배포를 거친다. 두 경로 모두 제품 자체의 권한 검사를 유지한다.

| 기본 시스템을 연결하는 위치 | 무엇을 할 수 있나 | 확인할 한계 |
|---|---|---|
| [HTTP 프록시와 애플리케이션](deployment.md#servers) | Python·Rust 프록시, nginx 등의 외부 인가 요청, Python WSGI·ASGI 미들웨어, 직접 호출하는 `Engine.evaluate`와 `feedback` | 외부 인가 요청에서는 원본 본문과 실제 응답을 알 수 없다. 본문 검사 범위는 [배포 가이드](deployment.md#what-is-read-of-a-body)를 따른다 |
| [Claude Code와 MCP](deployment.md#ai-agents) | 도구 실행 전 훅, 실행 후 결과, 표준 입출력 MCP 프록시, 도구 정의 변경 검토 | 연결한 세션과 프록시를 통과하는 작업만 검사한다 |
| [호스트 센서](../src/dynamic_immunity/sensors/) | SSH·nginx 인증 실패와 카나리아 파일 변경을 현장 엔진에 반영한다 | 로그와 파일 상태는 발생 후에 읽는다 |
| [공급망과 패치](deployment.md#security-updates) | 의존성·SBOM과 권고를 대조하고 등록된 업데이트나 격리된 코드 패치를 검토한다 | 적용과 복구에는 승인과 제품별 결과 확인이 필요하다 |
| [운영과 정책 공유](fleet.md) | 대시보드·Prometheus, [알림과 승인 채널](channels.md), Fleet 허브·백신 팩으로 사건과 정책을 공유한다 | 채널 승인과 기업 정책 서명은 별도 절차다 |

[기업용 계약](../src/dynamic_immunity/control/model.py)에는 **16개 영역, 53개 작업, 51개 신호**가 있다. 작업 이름은 영역과 동작을 점으로 이은 값이다. 예를 들어 `database.read`를 확인해도 `database.export`에는 자체 검사 기록이 필요하다. 아래의 모든 작업은 해당 제품이 신뢰하는 실행 지점에 연결해야 효력이 있다.

| 영역 | 계약에 정의된 동작 | 구현된 연결 지점과 현장에 남는 일 |
|---|---|---|
| `web` | `request`, `admin` | 인증을 마친 프록시의 `/check` 또는 앱의 `client.permits`. 관리 작업 구분은 서비스가 맡는다 |
| `agent` | `tool` | Claude Code 훅과 Python 도구 판정에 `agent.control_client`를 지정한다 |
| `mcp` | `call` | MCP 호출은 `agent.tool`과 `mcp.call`을 모두 검사한다 |
| `vdi` | `connect`, `session` | [Guacamole](guacamole.ko.md) 터널 개설과 [세션별 승인 조치](sessions.ko.md)를 구분한다 |
| `iam` | `login`, `grant`, `session` | Keycloak·사내 앱은 개별 세션을 조회·조치한다. 로그인과 권한 부여에는 제품 내부의 인가 훅이 필요하다 |
| `pam` | `checkout`, `elevate`, `session` | Vault 감사 입력과 사내 PAM 세션을 연결한다. 자격 증명 대여·권한 상승은 실행 전 검사 지점이 필요하다 |
| `host` | `execute`, `file`, `syscall`, `egress` | [호스트 감사](host-audit.ko.md), Linux 파일 열기 훅과 모듈 감시가 있다. 전역 통제는 OS·EDR 연동에 달려 있다 |
| `network` | `connect`, `egress` | HAProxy는 새 TCP 연결을 검사한다. 송신 통제는 방화벽·프록시의 집행 지점에 연결한다 |
| `database` | `read`, `write`, `admin`, `export` | SQLite 인가 함수, SQLAlchemy 실행·커밋, 계정별 DB 뷰가 있다. DB 뷰 권한 갱신 횟수와 개별 SQL 실행 횟수를 분리한다 |
| `virtualization` | `console`, `configure`, `snapshot`, `delete` | [libvirt·polkit](virtualization.ko.md)에서 설정한 권한을 검사한다. vCenter 명부 조회는 관측에 해당한다 |
| `gerrit` | `read`, `push`, `merge`, `permissions`, `plugin`, `delete` | 수신·ref 변경 훅은 `push`에 연결된다. 병합, 삭제와 설정 변경 등은 별도 인가 지점에서 확인한다 |
| `jenkins` | `build`, `configure`, `deploy`, `credentials` | 내장 배포 훅은 `deploy`를 담당한다. 나머지는 관리자가 통제하는 플러그인이나 공통 라이브러리에 연결한다 |
| `cloud` | `read`, `write`, `grant`, `delete` | Kubernetes Pod 생성·갱신은 `cloud.write`에 연결된다. CloudTrail은 감사 자료를 제공한다 |
| `backup` | `write`, `delete`, `retention`, `restore` | 백업 상태와 표본 검증, 삭제·보존 변경 거부, 별도 서명 후 격리 복원을 제공한다 |
| `recovery` | `configure`, `failover`, `restore`, `delete` | 삭제는 거부한다. 복구·전환·설정 변경은 일회성 복구 승인이 필요하며 실제 전환은 제품이 수행한다 |
| `service` | `access`, `read`, `write`, `admin`, `export` | Envoy와 장기 TCP 세션은 `access`, 일반 Git 수신 플러그인은 `write`를 사용한다. 사내 앱은 OpenAPI·SDK·바이너리 브리지·콜백으로 연결한다 |

[입력 필드 맵 28개](../src/dynamic_immunity/control/adapters.py)는 WAF·nginx, Falco·Tetragon, Suricata, Windows·Linux 로그, Git·CI, IAM·PAM, VDI·가상화, 클라우드, DB·백업과 범용 JSON·OCSF 기록을 해석한다. 별도로 [공용 명부](managed-assets.ko.md), [수신기](ingress.ko.md), [OpenTelemetry](telemetry.ko.md)에서 자산과 신호를 받는다. 제품 수는 형식 수와 일치하지 않는다.

한 제품씩 등록해도 [중앙과 현장에 독립적으로 서명](inventory.ko.md#개별-시스템의-현장-전달)할 수 있다. `onboard connections`의 `checked_by_target`에서 작업별 최근 검사 자산 수를 본다. 미등록 자산까지 찾으려면 독립적인 기준 명부를 준비해 `onboard connect INVENTORY --scope SCOPE`와 `onboard coverage --gaps`를 실행한다.

[콜백 시험](../scripts/coverage_lab.py)은 15개 영역의 일반 작업 46개를 차례대로 실행하며 매번 서명된 현장 상태와 기준 명부를 대조한다. [실행 결과](../benchmarks/results/operation-coverage.json)에서 46개 작업 모두 검사 기록을 확인했다. 허용 138건, 정책 거부 46건, 제품 자체 권한 거부 유지 184건이다. 나머지 7개는 고정 거부 3개와 복구 승인 전용 4개로 일반 콜백 등록을 거부한다. 합성 입력과 임시 키로 확인한 결과다.

## 어떤 동작을 확인했나

시험은 로컬 또는 CI의 격리된 프로세스에서 수행했다. 실제 제품을 사용한 시험에도 합성 업무, 위험 신호, 시범 시간이나 모의 승인이 포함된다. 각 행의 링크에서 조건과 원본 결과를 확인할 수 있다.

| 영역 | 확인한 동작과 근거 | 추가 검증이 필요한 범위 |
|---|---|---|
| 자산 관리 | [NetBox](../benchmarks/results/mesh-netbox.json) 장비 등록·추가·역할 변경·제거, [Ansible](../benchmarks/results/mesh-ansible.json) 정적 명부에서 경로 64개 연결 후 32개 철회. 사내 JSON·CSV 수집 | ServiceNow는 [모의 API 응답](../tests/test_fleet_catalogs.py)을 사용했다. 장비 목록을 읽었다는 사실만으로 해당 장비에서 업무가 차단됐다고 볼 수 없다 |
| 로그·관측 | [OpenTelemetry Collector, nginx, Redis](../benchmarks/results/telemetry-lab.json), [Prometheus](../benchmarks/results/catalog-lab.json)의 서비스 추가·신호 누락·복구. [Syslog와 애플리케이션 수신](../benchmarks/results/receiver-lab.json) | 로그만 제공하는 제품에는 별도 실행 전 검사나 관리 API가 필요하다 |
| 웹·네트워크 | [HTTP 준비 검사](../benchmarks/results/prepare-lab.json), [HAProxy](../benchmarks/results/haproxy-model.json)의 TCP 접속 검사, [Envoy](../benchmarks/results/mesh-lab.json)의 HTTP·TCP 경로 자동 등록과 철회 | 프록시를 거치지 않는 트래픽, 범용 UDP, 스위치·방화벽 전체 설정 변경은 별도 영역이다 |
| 데이터베이스 | [PostgreSQL·MySQL](../benchmarks/results/database-lab.json)의 DB 목록·통계와 앱 트랜잭션 검사, [계정별 뷰](../benchmarks/results/database-views.json), [SQLite](../benchmarks/results/managed-gate.json)의 기존 연결에서 조회 거부 | 원본 테이블 직접 권한과 앱 외부 경로도 점검해야 한다. SQL Server·Oracle의 모든 문장에 대한 권한 검증은 남아 있다 |
| 기존 업무 프로그램 | [Unix 계정별 경로](../benchmarks/results/stream-agents.json), [Windows 명명된 파이프](windows-stream.ko.md)와 [MySQL 실측](../benchmarks/results/windows-stream.json), [열린 DB 세션](../benchmarks/results/stream-databases.json)과 [Redis 96개 연결](../benchmarks/results/stream-redis.json)의 선택적 철회 | 각 앱이 사용하는 소켓이나 파이프 설정이 필요하다. 이미 완료된 작업을 되돌리는 기능은 별도로 구현해야 한다 |
| Redis·Valkey·Memcached·PostgreSQL·MySQL | [세션·직접 호출](stream-commands.ko.md), [서버 모듈과 쓰기 보호](write-protection.ko.md). Lua 호출·키 분석과 커밋 전 판정을 [실서버에서 검증](../benchmarks/results/stream-commands.json)했다 | 서버 모듈은 전용 계정의 등록 작업에 한한다. 이미 확정된 쓰기와 외부 부작용은 별도 대사가 필요하다 |
| 운영체제 | [Windows 이벤트 로그](../benchmarks/results/host-windows.json), [Linux 저널](../benchmarks/results/host-linux.json), [macOS 통합 로그](../benchmarks/results/host-macos.json) 수집·재전송·등록 철회. [파일 접근](../benchmarks/results/host-gate.json)은 앱에서 확인 | 모든 프로세스·시스템 호출·장비 격리에 대한 OS 전역 집행은 별도 EDR 또는 네이티브 연동이 필요하다 |
| 인증·세션 | [Keycloak 및 사내 앱](../benchmarks/results/session-lab.json)에서 승인된 로그인 한 건만 종료하고 같은 사용자의 다른 세션 유지 | Active Directory·Entra ID·PAM 제품별 권한 변경과 기존 세션 회수는 실제 제품에서 확인해야 한다 |
| 가상화 | [QEMU·libvirt·polkit](../benchmarks/results/virtualization-lab.json)에서 대상 VM 작업을 거부하고 다른 VM과 기존 권한 거부 유지 | [VMware](../benchmarks/results/catalog-lab.json)는 vcsim·govc로 VM 네 대를 조회했다. 실제 vCenter와 Hyper-V에서의 작업 통제는 미검증이다 |
| VDI | [Apache Guacamole](../benchmarks/results/desktop-lab.json)에서 두 종류의 JDBC 저장소를 사용해 데스크톱 자동 등록과 직접 터널 개설 전 거부 확인. 화면은 모의 VNC | [Azure Virtual Desktop](sessions.ko.md)은 API 계약 시험이다. 실제 테넌트, 상용 VDI와 기존 화면 세션 종료는 별도 검증이 필요하다 |
| 소스 관리와 CI/CD | [Git](../benchmarks/results/managed-gate.json)의 수신 훅, [Gerrit의 브랜치 변경과 Jenkins 배포](../benchmarks/results/managed-vendor.json)를 검사하고 제품의 실제 결과 대조 | 다른 병합·설정·권한 변경 경로도 개별 작업에서 검증해야 한다 |
| Kubernetes | [API 서버와 etcd](../benchmarks/results/kubernetes-lab.json)에서 Pod 생성·거부 및 거부 객체 미저장 확인. [Service 명부](../benchmarks/results/mesh-lab.json)에서 경로 추가·철회 | 워커가 있는 운영 클러스터, 실행 중 컨테이너와 다중 클러스터 장애는 시험 범위 밖이다 |
| 백업·재해복구 | [Restic·rest-server](../benchmarks/results/recovery-lab.json) 표본 검사, 독립 승인과 서명을 통한 격리 복원, 복원 DB 100행 재조회 | [Velero](../benchmarks/results/velero-lab.json)는 실제 API에 CRD와 합성 상태를 사용했다. 실제 컨트롤러 복원, 서비스 전환과 복구 목표 달성은 미검증이다 |
| 공급망·패치 | [OSV와 SBOM, nginx 권고, 선택형 CISA KEV](defense-experiments.ko.md) 대조. [격리된 nginx 업데이트](../benchmarks/results/nginx-update.json)에서 승인 후 버전 변경·재검사 | 설치 자산과 업데이트 작업을 미리 연결해야 한다. 악성 패키지 실행 이후의 비밀 교체, 침해 조사와 전체 복구는 별도 절차다 |

## 관리자가 확인할 구분

대상 제품에 전용 커넥터가 없으면 [미지원 제품 연결 스킬](connecting-products.ko.md)을 사용한다. 제품 프로젝트에 필요한 어댑터나 변환기를 만들고, 제품 측 기록으로 신규 수신을 확인한다. 감사 정보만 제공하는 제품은 관측 단계에 남는다.

14번에서 독립적인 기준 명부를 준비한 뒤 `onboard connect INVENTORY --scope SCOPE`와 `onboard coverage --gaps`를 사용한다. [두 SQLite 업무의 격리 시험](../benchmarks/results/coverage-site.json)에서는 읽기 후 2개, 쓰기도 한 뒤 4개, 쓰기 증거가 만료되면 2개의 작업을 확인했다. 기준 명부가 비자 자산 2개와 필요 작업 4개를 유지하면서 확인된 작업은 0개로 내려갔다.

```bash
immunity --home OBSERVER onboard connections --history
```

1. **자산 등록**은 명부의 범위와 역할이 맞는지 확인한다. `stream-check`와 `mesh-check`는 이 단계에서 서비스에 연결하지 않는다.
2. **관측**은 수집 시각, 누락과 오류를 확인한다. 읽기 실패 시 기존 자산 기록을 보존한다. 최신 권한이 증명되지 않으면 새 연결은 거부한다.
3. **접근 검사**는 현장 정책과 세대가 일치하는 검사 기록으로 확인한다. `recent_gate_checks`에는 거부가 포함된다.
4. **연결과 업무 결과**는 각각 별도다. `stream_opened`와 `stream_backend_errors`로 백엔드 연결을 확인하고 DB 세션, 실제 브랜치, 배포 결과 또는 복원 파일을 독립적으로 대조한다.
5. **운영 효과**는 보호 대상의 실제 트래픽, 정상 업무 차단, 누락, 지연, 장애와 복구 자료가 있어야 산출할 수 있다. [4,096개 합성 자산](../benchmarks/results/managed-assets.json)과 [15개 영역 46개 작업의 콜백 시험](../benchmarks/results/operation-coverage.json)은 처리 규모와 인터페이스에 관한 결과다. 제품 수, 기업 전체의 보호율 또는 탐지율을 나타내지 않는다.

## 학습과 운영 자동화

[방어자와 연구 하네스](hyperagents.ko.md)는 사건이 없을 때도 등록한 정상 업무와 제한 사례로 실험한다. 설정한 모델은 새 방어 규칙, 학습기와 다음 실험을 선택하는 절차를 작성할 수 있다. [새 제품 연동](connectors.ko.md)은 검토한 업무 예시, 스키마와 인증 계약을 사용한다. 모델이 생성한 코드는 별도 사례로 검증한다. 운영자가 제공하지 않은 관리 권한을 자동 취득하거나 업무 시스템에 임의의 코드를 설치하지 않는다.

[알림과 승인](channels.md)은 Slack·Discord·Telegram, 대시보드와 CLI를 지원한다. 일반 웹훅은 알림용이다. 제품 업데이트는 등록한 작업과 승인 대상이 일치할 때 실행하며, 기업 정책은 독립 검증과 서명, 시범 적용을 거친다. 공급망 사고에서는 단순 버전 교체 후에도 남은 위험을 따로 확인한다.

## 핵심 동작의 검증 순서

| 우선순위 | 작업 | 완료를 확인할 방법 |
|---|---|---|
| 1. 수집과 증거 | 승인한 업무와 기준 명부, 실제 수신과 검사 결과를 대조 | 누락, 중복, 만료, 관측 전용, 실제 검사와 업무 성공을 각각 구분한다 |
| 2. 방어 진화 | AI가 만든 학습기를 이전 평가, 해결한 업무와 기업 시나리오에서 재검사 | 정상 업무에 대한 새 거부나 이전 방어의 손실이 있으면 후보를 기각한다 |
| 3. 승인과 복구 | 형식·권한 변경, 새 권고나 공급망 사고에서 대상과 조치 범위를 재검토 | 승인과 서명 이후 시범 적용, 실패 시 중단, 원복 및 독립적인 업무 검증을 확인한다 |
| 4. 운영 효과 | 승인받은 별도 환경에서 장기 효과를 비교 | 연결 누락, 오탐, 미탐, 지연, 복구 시간과 업무 성공률을 동일 범위에서 대조한다 |

최종 기준은 지정한 기업의 자산과 주요 업무마다 **확인된 보호 경로, 마지막으로 확인한 결과, 남은 공백과 복구 방법**이 보이는 것이다. 미지원 제품도 목록에 남기고 관측·권한·제품 API 중 무엇이 부족한지 구분해야 한다.

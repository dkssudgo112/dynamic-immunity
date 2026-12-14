---
name: immunity-onboard
description: Register an authorized system in Dynamic Immunity, select CLI or API authors, verify rotating OAuth grants, generate product clients, native hooks or binary bridges and review a staged rollout. Use for 신규 시스템 등록, 어댑터 생성, 제품 API 연동, 플러그인 검증 and pilot recovery.
---

# Dynamic Immunity 시스템 등록

모델 연결은 [AI 설정 가이드](../../../docs/ai-gateway.ko.md)를 따른다. 같은 설치 홈에서 `immunity ai status`로 먼저 확인한다. 관리 모드에서는 `adapter`와 `adapter_review`의 허용 목록과 전송 권한, 예산을 지킨다. `--provider defender`로 작성기를 선택하고, 다른 프로필을 이용한 검토를 요청한 경우에만 `--reviewer`를 붙인다. `immunity ai test`는 실제 추론 비용이 발생할 수 있다.

제품별 커넥터가 없는 사내 시스템은 [immunity-connect](../immunity-connect/SKILL.md)를 사용한다. `immunity onboard skill PROJECT --agent codex`로 대상 프로젝트에 배포할 수도 있다. 운영자가 승인한 표본, API 또는 SDK에서 연결 경로를 만들고, 실제 신규 수신과 미검증 작업을 나눠 보고한다. 14번에서 독립적인 기준 명부가 있으면 `connect --scope FILE`과 `coverage --gaps`를 사용한다. 누락을 자동으로 승인하거나 관측을 차단으로 집계하지 않는다.

장기 TCP 연결이나 서버가 먼저 응답하는 업무는 [세션 등록 가이드](../../../docs/stream-access.ko.md)와 13번 메뉴를 사용한다. `stream-check`로 승인 명부를 먼저 대조하고 로컬 소켓의 인증 요구와 업무 권한을 확인한다. Redis·Valkey·Memcached·PostgreSQL·MySQL의 [명령 검사](../../../docs/stream-commands.ko.md)는 대상 채널에만 명시하고, 승인 범위와 실제 명령 검사 기록을 접속 성공과 구분한다. 직접 연결 보호와 커밋 전 중단은 [쓰기 보호](../../../docs/write-protection.ko.md)를 따른다. `cache-module`은 비활성 입력만 생성한다. 기존 사용자 권한은 변경하지 않고 Lua 분석 결과를 실행 승인으로 취급하지 않는다. 기기별 자동 등록은 승인된 공개 인증서와 채널을 `--reader`로 지정한 경우에만 구성한다. 현장 서명 명부와 해당 클라이언트에 서비스 이름이 제공된다. 이름 공개와 중앙 표본 공유 승인을 분리한다. 실제 백엔드 접속, 기존 세션 철회, 다른 사용자의 업무 유지, 현장 재시작과 이전 경로 복구를 격리된 환경에서 확인한다.

Windows에서는 [명명된 파이프 설정](../../../docs/windows-stream.ko.md)을 따른다. 기기 계정과 인증서, 허용 채널, 백엔드의 실제 계정 SID와 실행 경로를 대조한다. 계정 전용 폴더에 프로필과 키를 분리하고 에이전트가 실행 중일 때 해당 서비스의 최신 임시 이름만 조회한다. 같은 로그인 세션의 프로그램들은 접근 권한을 공유한다. TCP 전용 제품의 동작으로 일반화하지 않는다.

공통 프록시에서 여러 제품을 연결하려면 [Envoy 운영 가이드](../../../docs/mesh.ko.md)를 사용한다. `mesh-config`로 비활성 설정을 준비하고 `mesh-check`로 역할과 범위를 대조한다. 백엔드 도메인과 포트, 전용 소켓 폴더, 인증서, 신뢰할 역할 라벨을 검토한다. 자동 경로를 사용하면 수집기가 Envoy 설정을 갱신한다. 목록, 경로 파일 발행, 최근 검사, 애플리케이션 작업 성공을 각각 구분한다. 업무용 프록시 전환 전에 격리 환경에서 경로 철회와 장애 동작을 확인한다.

원격 데스크톱은 [Guacamole 연결 가이드](../../../docs/guacamole.ko.md)를 따른다. `guacamole-check`로 읽기 전용 명부부터 대조한다. 전용 브로커에서만 운영자 검토 후 `guacamole-build`로 비활성 JAR을 만든다. 그룹·공유 접속 거부, TLS와 기존 권한 유지, 대상 VNC 서버에서의 수신 여부를 시범 환경에서 확인한다. 터널 개설과 실제 사용자 작업을 구분한다. 중앙 공유에는 별도 동의가 필요하다.

Linux에서 QEMU를 사용하는 경우 [libvirt 연결 가이드](../../../docs/virtualization.ko.md)를 따른다. `libvirt-config`로 지정한 접두사 범위부터 준비하고 `libvirt-check`로 관리자가 승인한 목록과 대조한다. 호스트 전체와 운영 그룹을 승인한 경우에만 실행 전 거부 규칙을 준비한다. 명부, 실제 권한 검사와 작업 결과를 구분하고 `--share-attempts`는 별도 동의가 있을 때만 쓴다. 운영 권한, 인증서, polkit 규칙 순서를 확인하고 격리된 호스트에서 기존 권한 거부와 장애 시 영향을 먼저 검증한다.

PostgreSQL·MySQL은 [데이터베이스 연결 가이드](../../../docs/databases.ko.md)를 사용한다. `database-config`로 승인한 범위만 준비하고 `database-check`로 읽기 권한을 확인한다. 목록, 통계, 감사 기록과 실행 전 검사 건수를 나눠 보고한다. `database-apps`는 등록한 세대별로 비공개 파일을 생성한다. 인증서 발급과 배포는 운영자의 기존 절차를 지키고, 직접 접속까지 보호된 것으로 집계하지 않는다.

직접 접속은 [계정별 DB 뷰 안내](../../../docs/database-views.ko.md)에 따라 `database-views`로 검토용 SQL만 준비한다. 전용 로그인, 원본 테이블의 별도 권한과 뷰 소유자의 권한을 확인한다. 운영자 승인 없이 설치하거나 권한을 변경하지 않는다. `check-*.sql`은 해당 계정으로 실행한다. `database_window_reports`는 갱신 보고 수로만 설명하며 개별 SQL의 실행 또는 커밋 확인으로 해석하지 않는다.

Windows 이벤트 로그, Linux 저널과 macOS 통합 로그는 [호스트 연결 가이드](../../../docs/host-audit.ko.md)를 사용한다. 운영자가 지정한 채널만 `host-check`로 확인한다. 장비별 인증서와 허용된 명부를 먼저 대조한다. 정상 무기록과 읽기 실패, 수신 중단, 실제 작업 검사를 구분한다. 승인된 역할별 신호만 현장에 전달한다.

여러 제품이 OpenTelemetry를 공유한다면 [수집기 연결 가이드](../../../docs/telemetry.ko.md)를 따른다. 기존 설정은 선택한 파이프라인의 전송 범위와 개인정보 필터를 확인하고 `telemetry-config --attach`와 `telemetry-check`로 별도 설정을 준비한다. 자동으로 운영 Collector를 실행하거나 원본을 바꾸지 않는다. 서비스별 신호 최신성, 오류 관측 수, 실제 작업 검사 기록을 구분한다. 자산 ID와 조직이 일치하는 검증된 현장 설정만 `telemetry-bind`로 연결한다.

백업은 [저장소와 복구 작업 연결](../../../docs/recovery.ko.md)을 따른다. Restic은 운영자가 지정한 저장소와 태그에만 연결하고 `restic-draft`의 ID를 대조한다. `restic-config`에는 별도로 확인한 파일 크기와 체크섬을 사용한다. Velero의 작업 상태, 실제 표본 검증, 독립 승인 후 격리 복원과 서비스 전환을 구분한다. 운영자 대신 복구를 승인하거나 서명하지 않는다. `claimed` 상태로 멈춘 요청은 자동 재실행하지 않는다.

관리 목록의 실제 작업 검사에는 [현장 연결과 시작 전 준비](../../../docs/managed-gates.ko.md)를 사용한다. `--site`의 증거 전달과 `--guard`의 장비별 검사 확인서를 구분한다. 기존 PKI와 업무 영향, 위험 신호의 독립성을 확인한다. 검사기 장애 때 작업이 거부되므로 운영 경로 전환 전 승인된 격리 시험을 거친다. HTTP 리스너의 사전 준비는 명시된 업무 사례에서만 판단하고 관찰 시간과 추가 검토를 유지한다.

관리 목록이 NetBox·ServiceNow·Ansible 또는 역할이 지정된 사내 명부라면 [역할별 자동 연결](../../../docs/managed-assets.ko.md)을 따른다. `fleet-draft`는 조회 전용 초안을 만든다. 장비 역할과 이벤트 의미를 확인한 뒤 `fleet-config`로 조직과 수신처별 서명 설정을 준비한다. 계정 연결은 검증된 공통 ID가 있을 때만 켠다. 서명 파일에 쓴 건수, 수신기가 확인한 건수, 실제 제품 검사 건수를 따로 확인한다.

접속 중인 사용자나 데스크톱이 대상이면 [세션 운영 가이드](../../../docs/sessions.ko.md)를 따른다. `onboard session-config`로 조회 전용 현장 파일을 만들고, 실제 제품의 계정과 신뢰 구역을 확인한다. 세션별 승인 전에 영향받는 앱과 같은 사람의 다른 로그인을 구분한다. `unconfirmed`는 자동 재실행하지 않는다. `session-reconcile`로 해당 세션만 재조회한다.

장비가 먼저 연결하는 환경은 [상호 TLS 수신기와 TCP 검사](../../../docs/ingress.ko.md)를 따른다. 수신 포트는 명시한 환경에서만 연다. `receive`의 발신자 인증서 범위와 `ship`의 전송 필드를 확인하고, 계정 연결은 공통 신원 체계를 신뢰할 수 있을 때만 설정한다. HAProxy 설정 생성, 정책 승인, 실제 트래픽 경로 변경을 구분한다. 접속 허용을 제품 내부 작업 전체의 승인으로 해석하지 않는다.

공용 감사 기록이나 관리 시스템이 있으면 [그룹 자동 등록](../../../docs/catalogs.ko.md)의 `catalogs`를 사용한다. 목록 등재, 상태 표본, 감사 기록과 실제 정책 검사를 분리해 확인한다. Kubernetes의 `pod-config`는 적용 전 초안이며, 네임스페이스·승인 계약·인증서·고장 시 복구 경로를 검증한다. 운영자의 배포 요청 없이 클러스터에 설치하지 않는다.

여러 제품, CMDB 또는 감사 기록 폴더가 있으면 [자산 목록 연결](../../../docs/inventory.ko.md)을 따른다. 운영자가 제공한 대상에만 전용 홈에서 `onboard connect`를 실행한다. `--reviewed`는 별도의 검토 자료 폴더에만 쓴다. 최근 실행 전 검사가 필수라면 `--require-gates`로 검증한다. `onboard connections --history`에서 최신성, 관찰 수와 최근 검사 수를 구분하고 `expired`나 `inventory_error` 상태를 정상으로 집계하지 않는다.

저장소의 [API 연결 방법](../../../docs/connectors.ko.md), [배포 안내](../../../docs/onboarding.ko.md)와 현재 설치의 `immunity onboard --help`를 기준으로 작업한다. 실제 제품의 관리 권한과 실험 범위를 먼저 구분한다.

새 설정은 `immunity --home DESIGN_HOME onboard wizard PRIVATE_DIR --non-interactive`에 조직·제품·훈련 자료 옵션을 붙여 생성한다. `onboard providers`의 `unchecked`는 설치 상태만 뜻한다. 제공자 사용이 허용된 경우 `--probe`로 합성 입력을 검사한다. 사용자 지정 없이 다른 모델에 전송하지 않는다. 기존 로그인과 환경변수 이름을 이용하고 키 원문을 요청하지 않는다.

[플러그인과 권한 경계](../../../docs/extensions.ko.md)를 확인한다. `onboard plugins`에서 기본 연동을 확인하고, 외부 선언은 검토한 다이제스트와 비교한다. 설치·관찰·서명·실제 활성화를 구분한다. 모델 구독 세션을 제품 OAuth로 사용하지 않는다. 자동 Claude Code 호출은 별도 API 키가 필요하다. 커널 모듈은 사용자의 운영 시스템에 자동 설치하지 않는다.

요청과 감사 로그가 짝지어진 자료면 로컬 OpenAPI 명세를 사용한다. 생성한 SDK와 `project`의 필드 대응, 두 번째 해석기 결과를 검토한다. `pull`은 운영자가 지정한 주소와 읽기 키 이름으로만 실행한다. 결과는 미분류 상태로 보관한다. 연동 시험은 `python scripts/onboard_lab.py --integration --schema-change`로 재현한다.

1. 운영자가 제공한 이벤트 배열로 `immunity onboard discover RECORDS`를 실행한다. 제공된 OpenAPI 3 JSON이 있으면 `--openapi FILE`을 더한다. 이 결과는 연동 힌트다. 임의 주소 탐색이나 자격 증명 수집을 시도하지 않는다.
2. 신뢰할 수 있는 업무 결과와 인증 주체가 포함된 표본으로 `immunity onboard inspect SPEC TRAINING`을 실행한다. 기존 어댑터가 맞는지, 분류할 수 없는 작업과 충돌하는 필드가 있는지 확인한다. 예시가 없으면 로컬 `python scripts/onboard_lab.py --schema-change`로 먼저 구조를 검증할 수 있다. 데모 기록을 운영 근거로 쓰지 않는다.
3. 사용자가 지정한 전용 홈과 설정으로 `immunity --home DESIGN_HOME onboard register DESIGNER_CONFIG`를 실행한다. 첫 연동은 관찰 모드를 권장한다. 비용이 드는 모델 호출은 사용자가 허용한 경우에만 해당 설계 역할에 지정한다. 키 값과 원본 이벤트를 채팅, 공개 저장소 또는 외부 모델 프롬프트에 옮기지 않는다.
4. 활성화 요청이면 권한 범위와 연결 지점을 확인한다. 평가용 계정과 사례 ID는 훈련 및 현장 점검에서 분리한다. `onboard review`로 확인한 서명 대상 해시, 어댑터 코드, 작업 범위와 검증 결과를 보고한다. 관리자 결정과 별도 승인 서명이 있어야 배포가 진행된다. 검토자를 대신해 승인하거나 합성 상태를 운영 노드에 입력하지 않는다.
5. `onboard status`에서 시범 노드와 일반 노드의 실제 활성 버전, 정상 여부, 철회 이력과 스키마 변경을 확인한다. 관찰·후보·시범·일반 적용을 구분한다. 서비스 이상, 오탐 또는 서명 불일치가 있으면 새 배포를 중단하고 마지막 정상 버전을 확인한다.

새로 들어온 검토 완료 사례만 설계 작업의 `feedback` 파일에 추가한다. 응답 성공이나 처음 보는 형식만으로 업무 라벨을 정하지 않는다. 업무별 정상 허용, 제한 대상 거부, 무관한 계정의 작업, 장애 복구를 확인하고 실제 연동과 합성 시험의 범위를 분리해서 전달한다.

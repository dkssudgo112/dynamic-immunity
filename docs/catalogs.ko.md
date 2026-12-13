# 관리 시스템 하나로 여러 자산 연결하기

하나의 관리 목록에 여러 종류의 장비가 있다면 [역할별 자동 연결](managed-assets.ko.md)을 사용한다. `fleet` 그룹은 NetBox·ServiceNow·Ansible·사내 명부의 소속과 감사 기록을 대조한다. 새 자산에 개별 설정을 복사하지 않아도 승인한 역할의 관찰 후보와 서명 경로를 사용할 수 있다.

장비나 수집기가 먼저 접속하는 경우와 HAProxy 뒤의 서비스는 [수신기와 TCP 연결 검사](ingress.ko.md)를 참고한다.

[English](catalogs.md) · [자산 상태와 측정](inventory.ko.md) · [개별 제품 학습과 승인](onboarding.ko.md)

한 곳에서 여러 서비스의 로그나 상태를 수집하고 있다면 자산마다 주소를 등록할 필요가 없다. 운영자가 허용한 범위의 목록과 기록을 읽고, 새 장비나 작업을 다음 조회 때 등록한다. 제품 이름을 모르는 경우에도 공통 감사 기록의 자산 ID나 OpenTelemetry 서비스 이름을 이용할 수 있다.

## 빠른 시작

아래에서 사용할 수 있는 항목만 남겨 비공개 `.immunity/systems.json`에 저장한다. 상대 경로는 이 파일의 디렉터리를 기준으로 한다. `systems`에 기존 개별 자산을 함께 둘 수도 있다.

```json
{
  "tenant": "office",
  "catalogs": [
    {"id":"apps","kind":"otlp","source":{"file":"otel.jsonl"}},
    {"id":"services","kind":"prometheus","job":"office","source":{"origin":"https://metrics.example.invalid","key_env":"DI_PRODUCT_METRICS"}},
    {"id":"jobs","kind":"jenkins","source":{"origin":"https://ci.example.invalid","auth":"basic","key_env":"DI_PRODUCT_CI"}},
    {"id":"projects","kind":"gerrit","prefix":"team/","source":{"origin":"https://git.example.invalid","auth":"basic","key_env":"DI_PRODUCT_GIT"}},
    {"id":"workloads","kind":"kubernetes","namespace":"office","source":{"origin":"https://cluster.example.invalid:6443","ca":"cluster-ca.pem","key_env":"DI_PRODUCT_CLUSTER"}}
  ]
}
```

```bash
immunity --home .immunity/observer onboard connect .immunity/systems.json --interval 10
# 다른 터미널에서 마지막 측정과 이력 조회
immunity --home .immunity/observer onboard connections --history
```

환경변수의 값은 비밀 저장소에서 주입한다. 기본 인증은 지정한 `DI_PRODUCT_` 키를 이용한 Bearer다. Basic은 사용자 이름과 API 토큰을 콜론으로 이은 값 전체를 읽는다. 키는 32바이트 이상이어야 한다. 사설 CA가 필요하면 `source.ca`에 공개 인증서 경로를 둔다. 응답에 있는 링크나 호스트 이름으로 접속하지 않는다.

| 입력 | 자동으로 찾는 단위 | 실제로 확인하는 항목 |
|---|---|---|
| `records` | 공통 로그의 `group_by` 값 | 제품별 이벤트, 기존 필드 맵 또는 검토한 표본에서 생성한 해석기 |
| `otlp` | 서비스 네임스페이스와 서비스 이름, 선택적으로 인스턴스 | [OTLP JSON 로그](https://opentelemetry.io/docs/specs/otlp/)의 시각, 이벤트 이름과 선택적 `user.id`. 본문은 폐기 |
| `prometheus` | 지정한 job의 인스턴스 | [instant query](https://prometheus.io/docs/prometheus/latest/querying/api/)로 같은 시점의 `up`과 원본 표본 시각 조회. 수집 실패 시 `target_down` |
| `jenkins` | 루트의 각 작업 | 완료된 마지막 빌드. 이력이 없거나 하위 폴더인 경우 대기 상태 |
| `restic` | 저장소 ID, 호스트 이름과 정렬한 원본 경로 목록으로 식별한 백업 대상 | [암호화 저장소 연결](recovery.ko.md) 후 시점 후퇴·누락 감시와 선택 파일 검증 |
| `velero`, `velero-restores` | 네임스페이스별 예약 작업 또는 복구 작업 | [백업·복구 상태](recovery.ko.md)에서 최근 결과, 부분 실패, 만료 확인 |
| `gerrit` | 지정한 접두사의 [프로젝트](https://gerrit-review.googlesource.com/Documentation/rest-api-projects.html) | 읽을 수 있는 프로젝트 목록. 푸시 검사는 [별도 훅](extensions.ko.md)으로 확인 |
| `kubernetes` | 한 네임스페이스의 `pods`, `deployments`, `services`, `statefulsets` 또는 `daemonsets` | 기본은 [메타데이터 목록](https://kubernetes.io/docs/reference/using-api/api-concepts/#metadata-only-fetches). Pod는 아래 절차로 개별 검사까지 확인 |
| `govc`, `vcenter` | VM 관리 객체 ID | 전원 상태를 조회한 시각과 결과 |
| `azure-vdi` | Azure Virtual Desktop 호스트 풀의 세션 호스트 | 마지막 하트비트와 상태. 세션 인가나 사용자 연결 종료는 포함하지 않음 |
| `keycloak` | 지정한 렐름에서 접두사가 일치하는 앱별 활성 로그인 수 | `session_count`는 앱이 여럿인 로그인을 한 번만 집계 |
| `azure-sessions` | 호스트 풀·세션 호스트·슬롯·시작 시각 | 세션별 상태. 실제 Azure 테넌트 미검증 |
| `app-iam`, `app-pam`, `app-vdi` | 관리 API를 제공하는 사내 앱 | 앱별 활성 세션 수 |

[세션 운영 가이드](sessions.ko.md)에서 `onboard session-config`로 기존 목록을 조회 전용 설정으로 옮기는 방법과 별도 승인 후의 단일 세션 조치를 설명한다.

`listed`는 목록에만 있는 자산이다. `catalog_metrics`는 최신 상태 표본이 있는 수, `catalog_events`는 최신 이벤트를 확인한 수다. `observing`에는 두 종류와 개별 입력의 관찰 수가 포함된다. `recent_gate_checks`는 실제로 작동 중인 검사 지점을 별도로 집계한다. `--require-gates`로 모든 자산의 최근 현장 검사를 요구할 수 있다. 목록 조회가 실패하면 이전 자산을 `catalog_error`로 유지하고 재시도한다. 빈 목록이나 일부 레코드 거부도 전체 성공으로 표시하지 않는다.

## 사내 시스템과 CMDB 대조

```json
{
  "id":"finance","kind":"records","domain":"database",
  "source":{"file":"transactions.jsonl"},
  "group_by":"/server/id",
  "roster":{"file":"assets.csv","group_by":"/asset_id"}
}
```

`roster`에는 자산 ID 열이 있는 전체 JSON 또는 CSV 목록을 쓴다. 목록에 없는 로그는 거부하고 기록이 전혀 없는 자산은 `waiting_for_events`로 표시한다. 문자열과 정수 ID를 구분하므로 CSV를 쓸 때는 로그의 ID도 문자열로 맞춘다. 목록을 생략하면 스냅샷은 이번 응답이 기준이고, 줄 단위 로그는 기존 구성원을 유지한다. 로그만으로 폐기 여부를 알 수 없으므로 자산 제거가 중요하면 전체 목록을 함께 제공한다. `records.source`는 일반 파일, SQLite 표 또는 고정 URL을 지원한다.

자산 ID는 그룹 ID와 해시 일부로 구성된다. 그룹 ID는 31자 이내의 소문자·숫자·밑줄·하이픈으로 쓰고 소문자로 시작한다. 사용자 입력을 파일명으로 직접 쓰지 않는다. 해시는 재현 가능하므로 익명성을 보장하지 않는다. 다음 입력은 `otlp`의 서비스 네임스페이스와 서비스 이름이다.

```bash
printf '%s\n' '["payments","ledger"]' | immunity onboard member-id office apps
```

`otlp`에서 서비스 네임스페이스를 생략한 경우 `default`를 사용한다. `instances: true`이면 세 번째 요소로 인스턴스 ID를 추가한다. `records`는 자산 ID 한 개, Prometheus는 job과 instance, Jenkins와 Gerrit은 각각 작업 이름과 프로젝트 이름 한 개, Kubernetes는 네임스페이스·리소스 종류·이름, VM은 관리 객체 ID, Azure VDI는 소문자 풀 이름과 호스트 이름을 쓴다.

이 ID로 `--reviewed` 폴더에 표본을 등록하거나 각 그룹의 `bindings`에서 ID별로 `design`, `monitor`, `max_age`를 지정한다. 기존 `forward`의 승인된 신호 맵에도 이 ID를 쓸 수 있다. 외부에서 보낸 라벨, 작업 주소나 명령으로 권한을 부여하지 않는다. 한 목록은 최대 64개 그룹, 개별 등록을 포함해 총 4,096개 자산까지 처리한다. 각 관리 API 읽기는 최대 2MiB, 자산당 한 주기에 최대 512건이다. 필요한 경우 조직이나 폴더별로 전용 홈을 나눈다.

## Kubernetes에서 새 Pod도 자동 검사하기

Service 명부와 접속 전 검사에는 [Envoy 경로 자동 등록](mesh.ko.md)을 사용한다. 아래 절차는 Pod 생성·변경을 처리한다.

관리자가 한 번 연결한 네임스페이스에서 이후 생성·변경하는 코어 v1 Pod를 검사한다. API 서버가 인증하고 인가한 요청에서 사용자와 컨테이너 설정을 추출한다. 일반·초기화·임시 컨테이너에 대해 이미지 다이제스트 고정, 루트 파일시스템 읽기 전용, 비루트 실행 설정을 계산한다. 이 값은 요청에 선언된 설정이다. 실행 중인 프로세스의 상태를 측정하는 기능은 포함하지 않는다.

1. `immunity onboard pod-spec office cluster office --gate`로 조직, 시스템, 네임스페이스에 묶인 계약을 만든다. `--gate`는 별도 심사에 쓸 계약을 정한다. 운영 승인을 대신하지 않는다. [승인과 시범 적용](onboarding.ko.md#4-독립-검증과-관리자-승인)을 거쳐 일반 노드가 이 계약의 서명된 정책을 적용했는지 확인한다.
2. 검토한 업무 사례는 `target`에 `cloud.write`, `event`에 `actor`, `time`, `event`와 세 불리언 `pinned`, `readOnly`, `nonRoot`를 지정한다. `request.operation`은 `admitPod`, `request.body`는 같은 세 불리언이다. 서로 다른 주체로 훈련, 검증, 현장 시험을 분리한다. [합성 표본](../scripts/kubernetes_lab.py)은 재현용이다.
3. 일반 현장 엔진의 `site.json`에 `monitor_env`를 설정하고 `onboard watch site.json --port 9461`을 실행한다. 작업 검사 키와 상태 확인 키를 분리한다. [Kubernetes 웹훅 인증](https://kubernetes.io/docs/reference/access-authn-authz/extensible-admission-controllers/#authenticate-apiservers) 설정에서 API 서버가 전용 클라이언트 인증서를 제시하도록 한다. API 서버의 클라이언트 인증서와 발급 CA를 모두 검증한다. 인증서를 교체할 때 두 쪽을 함께 갱신한다.

```bash
immunity onboard pod-admission spec.json office \
  --listen 127.0.0.1 --port 9443 --site-port 9461 --site-key-env DI_SITE_CLIENT \
  --cert hook.pem --key hook.key --client-ca api-client-ca.pem --client-cert api-client.pem

# 별도 터미널에서 리소스 초안 생성
immunity onboard pod-config spec.json office \
  --origin https://127.0.0.1:9443 --server-ca hook-ca.pem > validating-webhook.json
```

위 주소는 API 서버와 같은 호스트에서 접근하는 예다. 실제 배포에서는 API 서버가 도달할 수 있고 인증서와 일치하는 주소를 사용한다. 생성된 웹훅은 `failurePolicy: Fail`과 3초 제한을 사용한다. **웹훅을 사용할 수 없으면 대상 Pod의 생성·갱신이 중단될 수 있다.** 별도 시험 네임스페이스에서 허용, 거부, 인증서 교체와 복구 절차를 검증한 후 관리자가 적용한다. 삭제, 하위 리소스, 기존 Pod 종료와 다른 네임스페이스는 범위 밖이다.

4. API 서버에서 대상 Pod의 create, update, patch에 대해 최종 [감사 메타데이터](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/)를 남긴다. 신뢰한 전달 경로로 받은 JSONL 파일과 아래 설정을 `kubernetes` 그룹에 추가한다. `contract`에는 해당 운영 계약의 SHA-256을 넣는다. 암호화 키나 인증서 개인키를 목록에 넣지 않는다.

```json
{
  "audit":"audit/pods.jsonl",
  "admission":{"system":"cluster","node":"office","contract":"<64 hex digits>",
               "port":9461,"key_env":"DI_MONITOR_CLUSTER"}
}
```

API 서버의 최종 성공 기록에 남은 웹훅 이름, 계약 해시, 객체 UID 해시, 정책 개정 번호를 대조하고, 같은 호스트의 인증된 현장 엔진에서 최신 상태를 확인한다. 같은 이름의 새 객체에는 이전 객체의 실적을 붙이지 않는다. `dryRun`은 정책만 확인하고 통계에 넣지 않는다. 거부된 요청은 자산이 생기지 않아도 `catalogs[].admission_refusals`에 이번 회차의 수가 남는다. 쿠버네티스 전체를 통제했다고 해석하면 안 된다.

## 가상화와 VDI

- [`guacamole`](guacamole.ko.md)은 PostgreSQL이나 MySQL의 JDBC 명부를 자동으로 갱신한다. 브로커가 확인한 터널 개설과 접속 전 검사 횟수를 따로 기록한다.

- [`libvirt`](virtualization.ko.md)는 승인된 Linux 호스트의 `qemu:///system`에서 실행 중이거나 꺼진 VM을 UUID별로 추적한다. `--prefix`는 관찰에만 쓴다. 호스트 전체를 승인하면 별도 검토 후 polkit으로 지정한 그룹의 작업을 검사할 수 있다.

- `govc` 그룹에는 `folder`에 `/DC0/vm/Team` 같은 범위를 지정한다. `source`에는 고정 HTTPS `origin`, `ca`, `username_env`, `key_env`를 지정한다. 두 계정 변수명은 `DI_PRODUCT_`로 시작한다. 운영자가 검증한 [govc](https://github.com/vmware/govmomi/tree/main/govc) 실행 파일의 절대 경로와 **압축 해제된 파일**의 SHA-256을 각각 `DI_GOVC_BIN`과 `DI_GOVC_SHA256`에 별도로 지정한다. 프로그램은 지정한 폴더의 VM 전원 상태 한 속성만 조회하고 세션은 저장하지 않는다.
- `vcenter`는 고정 HTTPS `origin`과 `key_env`의 전용 API 세션을 사용한다. 기본은 [VM 목록 API](https://developer.broadcom.com/xapis/vsphere-automation-api/latest/api/vcenter/vm/get/)이며 구형 응답은 `legacy: true`로 선택한다. 비밀번호로 새 세션을 만들지 않는다.
- `azure-vdi`는 `subscription`, `resource_group`, `pool`을 지정한다. `source.origin`은 `https://management.azure.com`, `key_env`에는 읽기 전용 Bearer 토큰의 변수명을 둔다. [세션 호스트 목록 API](https://learn.microsoft.com/en-us/rest/api/desktopvirtualization/session-hosts/list?view=rest-desktopvirtualization-2024-04-03)에서 허용된 풀과 경로가 같은 다음 페이지만 조회한다. `max_age`는 하트비트 간격에 맞춘다. 두 REST 방식의 토큰 수명과 갱신은 외부에서 관리한다.

## 검증 범위

- [실제 관리 프로세스](../benchmarks/results/catalog-lab.json)에서 OpenTelemetry Collector로 서비스 2개를 등록하고 한 개를 추가했다. Prometheus에서 2개 중 한 대상의 수집 실패와 복구를 확인했다. VMware는 govmomi의 `vcsim`과 `govc`로 가상 머신 4개의 상태를 읽었다. vCenter REST와 Azure VDI는 [응답 계약 테스트](../tests/test_catalogs.py)만 수행했다.
- [Kubernetes 시험](../benchmarks/results/kubernetes-lab.json)은 실제 kube-apiserver와 etcd에서 Pod 2개 생성, 1개 거부 및 미생성, 두 객체의 현장 검사 이력 연결을 확인했다. 워커 노드가 없어 컨테이너는 실행되지 않았다. 승인과 시범 대기 시간은 합성했다.
- [Jenkins와 Gerrit](../benchmarks/results/vendor-lab.json)에서 작업 2개와 프로젝트 1개를 자동 발견했다. 각각 배포와 브랜치 변경에 대한 실행 전 검사도 별도로 검증했다.

# 공통 프록시로 여러 업무 서비스 자동 연결하기

[English](mesh.md) · [관리 명부](managed-assets.ko.md) · [현장 정책](managed-gates.ko.md) · [실제 접속 시험](../benchmarks/results/mesh-lab.json) · [목록 갱신 성능](../benchmarks/results/mesh-directory.json)

`immunity onboard`의 **12번**은 관리 명부를 읽고 승인한 역할에 맞춰 Envoy에서 HTTP 요청이나 TCP 연결을 검사한다. 자동 경로를 켜면 새 서비스마다 제품 코드를 수정하거나 프록시를 다시 시작할 필요가 없다. 최초에는 명부 읽기 권한, 인증서, 역할별 목적지, 독립적으로 검증한 현장 정책과 실제 트래픽 경로가 필요하다.

예를 들어 `portal`이라는 Kubernetes Service에 `dynamic-immunity.io/role=web`을 붙이면 다음 수집 주기에 `portal.apps.example.invalid` 경로를 준비한다. 사용자는 브로커의 전용 포트로 접속한다. 현장 검사에서 통과하면 Envoy는 `portal.managed.svc.cluster.local:9443`에 상호 TLS로 연결한다. 같은 명부에 `cache`라는 `store` 서비스가 생기면 `/run/di-services/cache.sock`에 연결하는 TCP 경로가 생긴다.

```mermaid
flowchart LR
    D["Kubernetes · NetBox · ServiceNow<br/>Ansible · 사내 명부"] --> O["목록 수집기"]
    O -->|"서명한 대상과 세대"| G["현장 정책 검사"]
    O -->|"경로 자동 갱신"| P["Envoy"]
    U["인증된 사용자 또는 워크로드"] -->|"상호 TLS"| P
    P <-->|"gRPC로 접속 전 검사"| G
    S["독립 보안 센서"] --> G
    P -->|"승인된 경로"| B["HTTP 앱 · TCP 서비스"]
    G -->|"서명한 검사 확인서"| O
    O -. "선택한 가명 신호" .-> C["중앙 연구 · 검토"]
```

## 1. 역할과 목적지 검토

업무 담당자가 `plan.json`에 역할별 연결 규칙을 지정한다. 아래 예시는 로컬 시범용이다. 실제 인터페이스, 대상 포트와 인증서 발급 정책을 검토한 뒤 운영에 적용한다.

```json
{
  "listen": "127.0.0.1",
  "port": 8443,
  "channels": {
    "front": {"suffix": "managed.svc.cluster.local", "port": 9443, "loopback": false},
    "data": {"socket_dir": "/run/di-services"}
  }
}
```

- `front`는 명부의 단일 DNS 라벨과 고정 접미사를 조합한다. 백엔드 인증서의 정확한 DNS SAN을 대조하고 전용 클라이언트 인증서를 제시한다. `loopback: true`는 같은 서버의 `127.0.0.1`을 사용하며 백엔드 인증서도 대조한다. 승인된 사설 DNS 영역만 사용한다.
- `data`는 전용 폴더 안의 `<서비스 ID>.sock`을 이용한다. 해당 폴더에는 연결을 허가한 서비스 소켓만 둔다. 관리 소켓과 분리하고 신뢰하지 않는 사용자의 파일 생성과 교체를 막는다.
- 명부의 IP 주소, URL과 Ansible 호스트 변수는 목적지로 쓰지 않는다. ID, 역할 라벨과 DNS를 수정할 수 있는 계정을 통제한다. 외부 클라이언트가 프록시를 거치지 않고 백엔드에 직접 접속할 수 있으면 해당 경로의 검사는 별도로 필요하다.

## 2. 등록 초안 만들기

검사기에는 `mesh` 선택 의존성이 필요하다. 아래 명령은 비공개 폴더에 `inventory.json`과 `collector.json`을 만든다. 운영 시스템 변경이나 리스너 시작은 없다. `proxy.pem`은 Envoy가 현장 gRPC에 접속할 때 제시할 전용 공개 인증서 한 장이다.

```bash
python -m pip install '.[mesh]'
immunity onboard mesh-config office branch .immunity/mesh \
  --namespace managed --api https://api.example.invalid:6443 \
  --ca cluster-ca.pem --key-env DI_PRODUCT_KUBE \
  --role web=front:http --role store=data:tcp \
  --node office --zone ingress --origin https://site.example.invalid:9444 \
  --proxy-cert proxy.pem --tls-dir /etc/di/tls \
  --service-suffix apps.example.invalid --clients staff.example.invalid \
  --discovery plan.json
```

[Kubernetes 목록 API](https://kubernetes.io/docs/reference/using-api/api-concepts/#metadata-only-fetches)에서 지정한 네임스페이스의 `services`에 대한 `list` 권한으로 메타데이터를 읽는다. 이름·UID·역할과 삭제 상태를 사용한다. 기본 라벨은 `dynamic-immunity.io/role`이다. `--role-label`로 바꿀 수 있다. 역할 매핑은 `역할=채널:http` 또는 `역할=채널:tcp` 형식이다.

다른 명부는 `--namespace`, `--api`, `--ca`와 `--key-env` 대신 `--roster roster.json`을 지정한다. [NetBox·ServiceNow·Ansible·JSON 또는 CSV 안내](managed-assets.ko.md)의 `roster` 객체 한 개만 파일에 넣는다. 예를 들어 `{"kind":"records","file":"assets.csv","key":"/id","role":"/role","incarnation":"/created"}`를 쓴다. 상대 경로는 생성한 명부 폴더를 기준으로 한다. 서비스 ID는 소문자 DNS 라벨 한 개여야 한다. 재사용되는 ID에는 생성 번호를 포함한다.

## 3. 수집기와 현장 연결

생성한 폴더에 CA와 필요한 명부 파일을 둔다. 출력에 표시된 서명용 환경변수마다 별도 키를 준비한다. [현장 설정 안내](managed-gates.ko.md)를 따라 수집기와 현장에 필요한 키만 배포한다. 첫 명령은 목록만 읽는다. 다음 명령은 10초마다 목록과 경로 파일을 발행한다.

```bash
cd .immunity/mesh
immunity onboard mesh-check inventory.json
immunity --home OBSERVER onboard connect inventory.json --interval 10 --require-gates
```

다른 터미널에서 같은 폴더를 기준으로 실행한다. 검토한 `site.json`과 서명한 정책에 `service.access`를 포함한다. `office` 현장에는 기존 HTTPS 포트와 추가 gRPC 포트가 필요하다. 두 포트는 같은 `--listen` 인터페이스와 서버 인증서를 사용한다. 기본 바인딩은 루프백이다. 원격 연결에는 허가된 내부 인터페이스를 선택하고 접근을 제한한다.

```bash
immunity onboard fleet-gate-config inventory.json site.json office.json \
  --exchange OBSERVER/connections --cert server.pem --key server.key \
  --client-ca workload-ca.pem --dns-suffix admission.example.invalid --port 9443
immunity --home OFFICE control --config office.json fleet-serve
```

Envoy의 전용 TLS 폴더에 다음 파일을 둔다. 개인키는 서비스 계정만 읽도록 제한한다.

| 파일 | 사용 목적 |
|---|---|
| `proxy.pem`, `proxy.key`, `site-ca.pem` | 현장 gRPC 연결. 프록시 인증서 지문과 단일 DNS SAN, 전용 접미사를 확인한다 |
| `gateway.pem`, `gateway.key`, `clients-ca.pem` | 동적 리스너의 인증서에는 `*.apps.example.invalid` 하나를 지정한다. 별도 클라이언트 CA로 사용자를 인증한다 |
| `upstream.pem`, `upstream.key`, `upstream-ca.pem` | TLS 백엔드용 상호 인증. 소켓만 쓰면 필요 없다 |

관리자가 `OBSERVER/connections/envoy-branch/envoy.json`과 같은 경로의 `cds.json`, `lds.json`을 검토한 뒤 Envoy를 시작한다. 파일에는 서비스 이름이 들어가므로 전용으로 보호한다. 테스트는 같은 호스트에서 실행했다. 별도 호스트를 쓰면 파일 경로와 원자적 교체를 보장해야 한다. [Envoy 파일 기반 갱신](https://www.envoyproxy.io/docs/envoy/latest/api-docs/xds_protocol)은 마지막으로 수락한 설정을 유지할 수 있다. 경로 파일 발행만으로 적용을 판단할 수 없다. TLS와 제어 주소를 바꾸면 설정을 재검토하고 관련 프로세스를 재시작한다.

**기존 프록시를 유지하려면** `--discovery`를 생략하고 `envoy-cluster.json`과 역할별 필터 조각을 검토한다. 서비스별 서버 인증서의 DNS SAN과 SNI가 일치해야 한다. 상호 TLS를 필수화하고 HTTP 라우터 또는 TCP 프록시 앞에 검사 필터를 둔다. 수동 로컬 경로 예시는 `{"portal":{"listen":"127.0.0.1","port":8443,"local_port":8080,"mode":"http"}}`다. `immunity onboard mesh-proxy inventory.json routes.json envoy.json --tls-dir /etc/di/tls --sha256 "$REVIEWED_DIGEST"`로 생성한다. 이 경우 `portal.pem`과 `portal.key`를 사용하고 로컬 백엔드는 평문 루프백이다.

## 4. 검사와 학습 자료 확인

```bash
immunity --home OBSERVER onboard connections --history
```

| 지표 | 의미 |
|---|---|
| `mesh_listed` | 승인한 역할에 연결된 명부 항목 수 |
| `mesh_published`, `mesh_publication_errors` | 자동 경로 파일에 쓴 대상 수와 발행 실패 명부 수 |
| `mesh_http_checked`, `mesh_tcp_checked` | 최근 검사 확인서가 있는 HTTP·TCP 서비스 수. 거부도 포함 |
| `systems[].gate.checks`, `denied` | 해당 대상과 정책 버전의 검사 횟수와 거부 횟수 |
| `mesh_emitted`, `mesh_pending`, `mesh_delivery_errors` | 이번 주기 중앙 전달 파일 기록 건수, 대기 건수와 전송 오류 |

현장은 [Envoy 인증 속성](https://www.envoyproxy.io/docs/envoy/latest/api-v3/service/auth/v3/attribute_context.proto)을 신뢰하므로 프록시 설정과 전용 키를 보호한다. 호출자 인증서는 `--clients` 아래 DNS 라벨 한 개 또는 지정한 SPIFFE URI 접두사 아래 한 개의 워크로드 ID를 가져야 한다. 예시는 `spiffe://example.invalid/ns/managed/sa/`다. 독립 센서는 `--sensors`로 별도 인증서와 출처를 등록하고, 명부 ID와 같은 인증서 주체를 사용한다. 사용자 계정과 이름이 같다는 이유만으로 자동 연결하지 않는다.

검사는 매번 수행하며 `service.access` 신호는 대상·사용자별 30초 구간에 한 번만 기록한다. 원본 HTTP 경로와 전달 헤더는 정책 입력이나 중앙 자료로 저장하지 않는다. `--share-attempts`로 명시적으로 허용하면 가명화한 요청 신호를 중앙에 보낸다. 접근 시도는 사건 판정이나 업무 성공을 뜻하지 않는다.

서명 명부는 최대 30초 동안 유효하다. 등록 정보가 바뀌면 이전 동적 경로를 거부한다. 경로 발행에 실패하면 해당 그룹의 작업 허용을 철회한다. 동적 그룹은 최대 1,024개 경로, 고정 설정은 최대 512개 로컬 서비스, 생성한 프록시는 동시 접속 1,024개를 기준으로 한다. 용량을 넘기기 전에 그룹과 프록시를 분리한다.

[HTTP 요청](https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_filters/ext_authz_filter)과 [클라이언트가 먼저 데이터를 보내는 TCP 접속](https://www.envoyproxy.io/docs/envoy/latest/configuration/listeners/network_filters/ext_authz_filter)을 검사한다. 기존 TCP 연결의 이후 명령이나 DB 내부 권한을 검사하지 않는다. 서버가 먼저 응답하거나 이미 열린 연결을 철회해야 하는 경우 [13번 세션 검사](stream-access.ko.md)를 별도 경로로 준비한다. 시범 적용 전에 기존 경로를 보관한다. 되돌릴 때는 신규 접속을 중지하고 검토한 이전 구성으로 복구한 뒤 정상 업무와 거부 동작을 재확인한다.

## 5. 검증 범위

```bash
PYTHONPATH=src python scripts/mesh_lab.py --envoy /path/to/envoy \
  --envtest /path/to/envtest --redis /path/to/redis-server --dynamic --rounds 30
PYTHONPATH=src python benchmarks/mesh.py --size 1024 --rounds 5
PYTHONPATH=src python scripts/mesh_directory_lab.py --envoy /path/to/envoy --ansible /path/to/ansible-inventory
```

[Ansible 실행 시험](../benchmarks/results/mesh-ansible.json)은 `ansible-inventory --list`로 격리된 명부를 만들고 한 Envoy 프로세스에서 연결 대상을 2개, 64개, 32개로 변경한다. 각각 다른 응답을 보내는 로컬 HTTP 서비스 32개와 TCP 서비스 32개의 목적지를 대조한다. 32개를 제외한 뒤에는 해당 요청이 백엔드에 도달하지 않았고 남은 서비스는 정상적으로 응답했다.

[NetBox HTTPS 시험](../benchmarks/results/mesh-netbox.json)은 실제 읽기 계정으로 지정된 사이트의 장비 목록을 조회했다. 최초 등록, 추가, 역할 변경과 삭제의 네 시점에서 HTTP·TCP 역할을 대조했다. 이 시험에서 장비 자체에 접속한 건수는 0건이다. 서버 초기화 뒤 인증된 첫 목록 조회를 따로 확인하고, 이후 수집은 운영 코드의 5초 제한을 그대로 사용한다.

[실제 연동 시험](../scripts/mesh_lab.py)은 격리된 Kubernetes API 서버와 etcd, Envoy 1.40.2, HTTP 앱, 인증을 요구하는 Redis를 사용한다. 동적 경로에서는 HTTP 백엔드의 상호 TLS와 Redis 전용 Unix 소켓을 확인한다. 업무와 위험 신호, 승인, 시범 시간은 시험용이다. 실제 Kubernetes 워커나 기업망을 사용하지 않았다. [1,024건 시험](../benchmarks/results/mesh-directory.json)은 모의 Ansible 명부의 서명·파일 발행을 측정한다.

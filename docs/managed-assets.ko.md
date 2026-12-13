# 관리 목록 한 번으로 새 자산까지 연결하기

제품별 코드 변경 없이 프록시에서 접속을 제한하려면 [Envoy 자동 경로와 권한 검사](mesh.ko.md)를 사용한다. Kubernetes Service 명부에는 `kind: kubernetes-services`와 관리자가 지정한 역할 라벨을 쓴다.

같은 관리 명부에서 개별 계정의 로컬 접속 경로를 자동으로 만들고 열린 TCP 세션을 철회하려면 [장기 연결 안내](stream-access.ko.md)를 참고한다.

공유 로그를 별도로 변환하기 어려운 Windows·Linux·macOS 장비는 [운영체제 직접 수집](host-audit.ko.md)을 사용한다. `host-bind`로 명부의 자산 ID와 장비 인증서를 연결한다.

실제 작업 검사와 장비별 확인서는 [현장 검사 설정](managed-gates.ko.md)을 따른다. `fleet-config`에 `--guard`를 추가하고 제품의 인증된 작업 경로를 연결해야 한다.

[English](managed-assets.md) · [그룹별 수집 방식](catalogs.ko.md) · [제품 검증 범위](inventory-labs.md) · [정책 서명과 현장 배포](enterprise.ko.md)

예를 들어 지점에 DB 서버가 한 대 더 들어오면 관리 목록의 기기 역할과 공용 감사 기록의 자산 ID를 대조한다. 역할에 연결된 변환 규칙과 검토 자료를 사용하고, 허용한 사건만 중앙과 지정된 현장에 각각 서명해 보낸다. 다음 조회부터 동작하며 장비 주소나 로그인 정보를 하나씩 추가할 필요가 없다.

**전제는 관리 목록과 신뢰할 수 있는 감사 경로다.** 제품이 기록을 보내지 않으면 목록에만 남는다. 실행 중인 업무를 막으려면 해당 작업을 확인할 수 있는 현장 검사 지점과 검증된 정책도 있어야 한다. 이 문서의 `fleet`은 `onboard connect`의 목록 형식이다. 웹 방어 노드끼리 규칙을 공유하는 [`immunity fleet`](fleet.md)은 별도의 명령이다.

## 1. 읽기 권한과 범위 정하기

개인 폴더에 다음과 같은 `directories.json`을 둔다. `source`는 감사 기록의 경로다. `roster.source`는 NetBox를 조회하는 관리 API다. 기록이 아직 없다면 `source`와 `group_by`를 함께 생략한다.

```json
{
  "tenant": "office",
  "catalogs": [{
    "id": "branch",
    "kind": "fleet",
    "roster": {
      "kind": "netbox", "object": "devices", "site_id": 12,
      "source": {"origin": "https://assets.example.invalid", "key_env": "DI_PRODUCT_NETBOX"}
    },
    "source": {"file": "audit.jsonl"},
    "group_by": "/device_id",
    "zone": "operations"
  }]
}
```

아래 표에서 사용할 목록에 따라 `roster`만 변경한다. API는 운영자가 정한 기본 주소에만 요청한다. 외부 목록의 링크, IP, 장비 주소와 Ansible 변수는 접속 대상으로 사용하지 않는다. TLS는 시스템 인증서 또는 `roster.source.ca`로 지정한 개인 폴더 안의 CA로 검증한다. 실험용 HTTP는 `127.0.0.1`만 허용한다. 전용 읽기 토큰은 `DI_PRODUCT_*` 환경변수에 주입한다. 32바이트 이상의 공백 없는 출력 가능 ASCII 문자열이 필요하다.

| 목록 | 감사 기록에서 대조할 값 | 역할과 관리 범위 |
|---|---|---|
| [NetBox REST](https://netboxlabs.com/docs/netbox/integrations/rest-api/) | `id`를 문자열로 비교 | 위 예시의 사이트 ID 안에서 `role.slug`로 연결한다. 장비는 `devices`, 가상머신은 `vms`다. 각각 별도의 그룹과 감사 입력을 사용한다. V2 읽기 토큰을 권장한다 |
| [ServiceNow Table API](https://www.servicenow.com/docs/r/api-reference/rest-apis/c_TableAPI.html) | `cmdb_ci.sys_id` | `{"kind":"servicenow","assignment_group":"11111111111111111111111111111111","active_statuses":["1"],"source":{"origin":"https://instance.example.invalid","key_env":"DI_PRODUCT_CMDB"}}`. 허가된 담당 그룹의 `sys_class_name`과 조직의 실제 설치 상태 코드를 확인한다. `X-Total-Count`가 필요하다 |
| [Ansible 목록](https://docs.ansible.com/projects/ansible/latest/dev_guide/developing_inventory.html) | 목록의 호스트 별칭 | `{"kind":"ansible","file":"hosts.json","group":"managed"}`. 신뢰하는 관리자가 만든 `ansible-inventory --list` JSON에서 해당 그룹의 하위 그룹까지 읽는다. 호스트 변수는 사용하지 않는다. 여러 승인 역할에 겹치면 보류한다 |
| 사내 JSON 배열 또는 헤더가 있는 CSV | `key`가 가리키는 안정적인 값 | `{"kind":"records","file":"assets.json","key":"/id","role":"/class","incarnation":"/created"}`. `incarnation`은 선택 사항이다. ID를 재사용한다면 생성 시각이나 재발급 번호를 포함한다 |

```bash
immunity onboard fleet-draft directories.json observe.json
immunity --home OBSERVER onboard connect observe.json
immunity --home OBSERVER onboard connections --history
```

첫 명령은 목록을 읽고 **같은 폴더의 새 파일**에 역할별 관찰 설정을 작성한다. 자산별 이름과 호스트 변수는 넣지 않는다. 자주 쓰이는 역할명은 영역 후보를 제안하고, 모르는 역할은 `service`로 남긴다. 초안에는 전송 서명, 자동 배포나 운영 변경 권한이 없다. 역할명·관리 주소가 들어갈 수 있으므로 파일을 공개하지 않는다.

## 2. 감사 기록으로 관찰하고 학습하기

예시의 `audit.jsonl`에는 한 줄에 한 건씩 `{"device_id":"42","time":현재_유닉스_초,"event":"change","actor":"업무_사용자_ID"}` 형태의 기록을 쌓는다. `group_by`는 수집자가 신뢰할 수 있게 부여한 ID를 선택해야 한다. 일반 사용자가 보낸 자기 신고 값을 사용하지 않는다. 장비가 직접 보내야 한다면 [상호 TLS 수신](ingress.ko.md)처럼 발신자를 검증하는 경로를 먼저 마련한다.

- `source`에는 [공용 파일, SQLite, 고정 URL 또는 등록된 API 수집기](inventory.ko.md)를 지정할 수 있다. JSONL은 처리한 위치를 기억한다. `"format":"otlp"`와 `"group_by":"service.instance.id"`를 지정하면 OTLP JSON 파일에서 인스턴스를 선택한다. `service.name`도 가능하다. 서비스 이름이 여러 시스템에서 같으면 고유한 인스턴스 ID를 사용한다.
- 이미 검토한 업무 표본은 역할에 `"design":{"training":"reviewed/database.json"}`로 지정한다. 한 역할의 장비들이 **관찰용 후보 하나**를 공유한다. 새 장비에서도 검토된 규칙을 재생해 `shadow` 결과를 내며, 같은 조회에서 장비 수만큼 모델을 호출하지 않는다. 검토 자료를 실제 이벤트 파일과 분리한다. 실시간 로그를 스스로 정답으로 정하지 않는다.
- `role_unmapped`, `role_conflict`, `inactive`일 때 해당 장비의 증거를 서명하지 않는다. 목록 밖의 기록 역시 거부한다. 역할·생성 번호 변경이나 최근 삭제 후 재등록 시 이전 기록을 걸러낸다. 장비와 수집기 시계를 동기화하고 최신 기록이 들어오는지 확인한다.
- 조회 중 페이지가 누락되거나 ID가 겹치거나 기존 목록이 전부 비면 해당 그룹은 `catalog_error`가 된다. 이전 목록을 보존하고 다른 그룹은 계속 관찰한다. 실제로 그룹 전체를 폐기한다면 검토 후 설정에서 해당 그룹을 제거한다. 마지막으로 기록한 상태와 현재 연결 상태는 구분한다.

## 3. 중앙과 현장에 전송하기

`observe.json`을 새 파일 `managed.json`으로 복사한다. 업무 담당자와 이벤트 의미를 확인한 뒤 대상 그룹의 `profiles`를 설정한다. 예를 들어 DB에서 이미 분류한 대량 반출 경보만 전송하려면 아래처럼 한다. 나머지 역할도 유지한다.

```json
{
  "databases": {
    "domain": "database",
    "signal": {"channel": "branchdb", "map": {"bulk_alert": "database.bulk"}}
  },
  "workstations": {"domain": "host"}
}
```

`signal`은 운영자가 승인한 채널 이름과 이벤트 대응표다. `format` 기본값은 `json`이며 [지원 형식](../src/dynamic_immunity/control/adapters.py)과 `fields`, `milliseconds`도 지정할 수 있다. 자산은 목록의 검증된 연결로 식별한다. 입력 본문에 든 임의의 `asset` 값을 신뢰하지 않는다. 같은 출처의 모든 역할에는 하나의 `zone`을 적용한다. 같은 감사 시스템의 복제본은 동일 구역으로 설정한다.

기본적으로 사용자와 세션도 장비별 가명으로 분리한다. 검증된 공통 계정 ID가 있는 출처에만 `signal.link_actors`를 `true`로 지정해야 서로 다른 구역에서 같은 사용자를 연결할 수 있다. 세션은 계속 분리한다.

```bash
immunity onboard fleet-config managed.json collector.json --site office=branchdb
```

현장 전송이 필요 없으면 `--site`를 생략한다. 여러 수신처는 `--site west=branchdb,branchweb`처럼 반복한다. 파일은 같은 폴더의 새 경로에 만든다. 명령이 출력하는 환경변수 이름마다 서로 다른 임의 키를 별도 보안 저장소에서 발급한다. `DI_FLEET_IDENTITY`는 수집기의 사용자 가명 키다. 실제 계정으로 작업을 판정할 현장에서는 동일한 조직 신원 기준을 사용한다. 중앙에는 제품 토큰이나 사용자 가명 키를 전달할 필요가 없다.

검토를 마치면 `managed.json` 최상위에 `"forward":"collector.json"`을 추가하고 실행한다.

```bash
immunity --home OBSERVER onboard connect managed.json --interval 10
```

| 파일 | 수신기 설정 |
|---|---|
| `OBSERVER/connections/central.jsonl` | 중앙의 `control` 설정에 `collector.json`의 `tenant`, `audience`, `sources`를 적용하고, 전달받은 파일 경로를 `spool`로 지정한다 |
| `OBSERVER/connections/site-office.jsonl` | 현장 설정에 `collector.json`의 `fleet_sites.office`에 있는 `sources`와 `audience`를 적용한다. `node`도 `office`로 설정하고 별도 신뢰 키·검사 대상·상태 점검과 `spool`을 준비한다 |

파일 전달은 운영자가 허용한 전송 경로로 구성한다. 수신처마다 접근 권한을 제한하고 각 파일은 128 MiB에 이르기 전 전달을 확인해 순환한다. 전송 실패 시 `delivery_errors`에 해당 수신처를 표시한다. `emitted`와 `site_emitted`는 현지 파일 기록 건수다. 실제 수신 수는 각 수신기의 서명 검증 결과로 확인한다.

[중앙 학습, 독립 검증과 시범 배포](enterprise.ko.md)를 마친 뒤 현장 노드가 설치한 정책을 적용한다. 새 장비의 조건이 맞으면 기존 검사 지점에서도 제한할 수 있다. 개별 장비에 방화벽이나 에이전트를 자동 설치하지 않는다. `--require-gates`는 최근 검사 영수증이 없는 장비를 통과시키지 않는다. `onboard connections --history`에서 최근 256회 및 90일 집계를 확인한다.

## 4. 검증과 한계

- [NetBox 4.7.7과 Ansible](../benchmarks/results/fleet-netbox.json)에서 신규 등록, 역할 변경, 인증 실패와 복구, 자산 제외를 시험했다. 제품 목록은 실제 로컬 서버와 정적 Ansible 목록이며 업무 기록은 합성 자료다. ServiceNow는 [모의 HTTP 응답](../tests/test_fleet_catalogs.py)으로 검증했다.
- [SQLite 검사](../benchmarks/results/fleet-gate.json)는 검토 사례 10건에서 학습한 세 신호의 조합이 새 장비들에서 들어왔을 때 이미 열린 연결의 읽기를 제한했다. 다른 계정의 조회와 제한 만료 뒤 복구를 확인했다. 독립 서명은 실제로 실행했고 담당자 승인, 시간 경과와 사건은 모의실험이다.
- [처리량 측정](../benchmarks/results/managed-assets.json)은 단일 호스트에서 합성 자산 4,096개와 16개 영역을 사용했다. NetBox와 ServiceNow의 실제 네트워크 지연, 운영 탐지율이나 기업 전체 보호율은 측정하지 않았다. 목록 전체의 자산 합계는 4,096개, 그룹은 64개, 역할은 그룹당 128개까지다. 일반 레코드 스냅샷과 CSV는 512행, 파일과 API 응답은 2 MiB까지다. 더 큰 환경은 관리 경계별로 수집기 홈과 목록을 분리한다.

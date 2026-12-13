# Windows·Linux·macOS 장비의 감사 기록 연결

[English](host-audit.md) · [관리 명부](managed-assets.ko.md) · [연결 상태와 이력](inventory.ko.md) · [제품별 정책 검사](managed-gates.ko.md)

장비가 먼저 관찰 서버로 접속한다. 같은 정책을 쓰는 장비에는 공통 `host.json`을 배포하고 개인키와 클라이언트 인증서는 한 대마다 따로 둔다. 새 장비가 보고를 시작하면 다음 수신 주기에 자동으로 목록에 올라온다. 관리 명부를 연결하면 보고한 적 없는 장비도 찾을 수 있다.

## 1. 수집할 채널 지정

터미널에서 `immunity onboard`의 7번을 선택하거나 다음 명령을 실행한다. 사설망 주소·제품명·채널은 운영자가 승인한 실제 값으로 바꾼다. 필요 없는 운영체제 옵션은 뺀다.

```bash
immunity onboard host-config office nodes private/endpoints \
  --endpoint https://observer.example.invalid:9543 --listen 10.0.0.8 \
  --dns-suffix clients.example.invalid \
  --windows system=System --linux billing=billing.service --macos desktop=org.example.desktop
```

이 명령은 새 디렉터리에 비활성 설정 두 개를 쓴다. 외부 장비를 검색하거나 설치하지 않는다. `--listen` 기본은 `127.0.0.1`이다. 범위를 좁혀야 하면 `--peer pc7.clients.example.invalid`를 반복한다. 전용 CA와 발급 절차로 해당 DNS 접미사를 통제한다.

| 위치 | 생성한 설정 | 별도 배포 파일 |
|---|---|---|
| 관찰 서버 | `observer/inventory.json` | 같은 폴더의 `server.pem`, `server.key`, `client-ca.pem` |
| 각 장비 | `agent/host.json` | 해당 장비 전용 `client.pem`, `client.key`, 서버 CA인 `server-ca.pem` |

서버 인증서의 이름은 접속 주소와 일치해야 한다. 각 클라이언트 인증서에는 DNS SAN이 하나 있어야 한다. 개인키에는 실행 계정만 읽을 수 있는 권한을 준다. POSIX에서는 그룹과 기타 사용자 권한을 제거하고 Windows에서는 ACL을 별도로 설정한다. 로컬 상태 홈도 장비마다 분리한다.

채널을 더 세분화하려면 `--inputs readers.json`을 사용한다. 다음 파일은 예시다. 같은 별칭을 명령줄과 파일 양쪽에 두지 않는다.

```json
{
  "agent": {"os":"windows","channel":"Application","provider":"Example Agent","event_ids":[711]},
  "orders": {"os":"linux","unit":"orders.service"},
  "desktop": {"os":"macos","subsystem":"org.example.desktop","category":"sync"}
}
```

- Windows는 로컬 [Windows Event Log API](https://learn.microsoft.com/en-us/windows/win32/api/winevt/nf-winevt-evtquery)로 지정한 채널과 선택한 공급자를 읽는다. `event_ids`는 숫자를 그대로 구분할 이벤트다. 공급자가 있어야 지정할 수 있다. 예시의 711은 `agent.id-711`로 보낸다. 나머지는 심각도로만 구분한다. `ForwardedEvents`는 중계 장비 하나로 취급하며 원래 장비의 신원 증명으로 쓰지 않는다.
- Linux는 [journalctl](https://www.freedesktop.org/software/systemd/man/latest/journalctl.html)로 시스템 서비스의 `_SYSTEMD_UNIT`을 선택한다. 단순 관찰은 `{"os":"linux","identifier":"app"}`도 가능하다. 실행 계정의 저널 열람 범위를 확인한다.
- macOS는 [통합 로그](https://developer.apple.com/documentation/os/logging)의 `subsystem`과 선택한 `category`를 읽는다. 기본 수준 이상의 영속 기록을 사용한다. 디버그 메시지까지 수집하지 않는다.

운영체제가 허용한 입력에서 시각, 채널, 승인한 이벤트 구분값과 장비 내부 키로 만든 중복 확인값만 추린다. 원본 메시지, 명령줄, 사용자 이름, 장비가 주장한 호스트명은 전송하거나 수신 DB에 보관하지 않는다. 계정 해석과 실행 차단은 [독립적인 제품 연동](enterprise.ko.md)으로 구성한다.

## 2. 로컬 읽기와 수신 확인

각 장비에는 해당 운영체제의 입력이 최소 한 개 필요하다. 실제 배포 전에 같은 실행 계정으로 아래 첫 명령을 확인한다. 로컬 기록을 읽어 건수와 상태를 출력한다. 네트워크 전송이나 읽기 위치 변경은 없다.

```bash
immunity onboard host-check agent/host.json
# 관찰 서버
immunity --home observer-state onboard receive observer/inventory.json --interval 10
# 각 장비
immunity --home endpoint-state onboard ship agent/host.json --interval 30
# 관찰 서버의 별도 터미널
immunity --home observer-state onboard connections --history
```

조직의 관리 도구로 장비마다 같은 송신 명령과 공통 설정을 배포할 수 있다. 전용 인증서와 개인키를 공통 이미지에 포함하지 않는다. `host.json`과 관찰 서버는 같은 그룹·조직·채널 설정을 사용해야 한다. 읽을 채널을 변경할 때는 전송 대기열을 먼저 비우고 송수신 양쪽을 함께 교체한다.

## 3. 명부를 기준으로 허용하기

공통 접미사로 자동 등록하기 전에 명부와 대조하려면 이 단계에서 만든 새 파일로 수신기를 기동한다. [NetBox, ServiceNow, Ansible 또는 사내 명부](managed-assets.ko.md)를 사용할 수 있다. 하나의 `fleet` 그룹과 호스트 역할을 담은 `observer/directory.json`을 준비한다. 이 파일에는 공용 감사 로그 소스를 넣지 않는다.

```json
{
  "tenant":"office",
  "catalogs":[{
    "kind":"fleet","id":"office","zone":"workstations",
    "roster":{"kind":"records","file":"assets.json","key":"/id","role":"/role","incarnation":"/generation"},
    "profiles":{"desktop":{"domain":"host"}}
  }]
}
```

`observer/assets.json`의 예시는 `[{"id":"pc7","role":"desktop","generation":1}]`이다. `pc7.clients.example.invalid` 인증서의 첫 레이블을 `pc7`과 대조한다. 명부 키는 소문자 DNS 레이블 한 개로 표현할 수 있어야 한다. 같은 ID를 다른 장비에 배정할 때는 세대 값을 바꾼다. 명부 연동 중에는 현재 명부에서 확인된 역할만 보고할 수 있다.

```bash
immunity onboard host-bind observer/inventory.json observer/directory.json observer/managed.json
immunity --home observer-state onboard receive observer/managed.json --interval 10
```

명부를 읽기 전에 들어온 요청은 다음 전송 주기에 다시 시도한다. 명부가 비정상적으로 비거나 조회에 실패하면 이전 자산을 오류 상태로 유지하고 신규 전송을 받지 않는다. 장비를 제거하거나 세대를 교체하면 처리 대기 중인 기록도 다시 대조한다. 새 소속 이전의 이벤트는 `prior_events`로 분리한다.

사건을 중앙이나 현장에 전달하려면 승인된 역할에만 `signal`을 지정한 후 [서명 채널 설정](managed-assets.ko.md)을 적용한다. 예를 들어 업무 담당자가 특정 공급자의 이벤트 의미를 확인한 경우에만 `{"domain":"host","signal":{"channel":"endpoint","map":{"agent.id-711":"host.process"}}}` 같은 형식을 사용한다. 테스트 코드 711 자체에는 실제 보안 의미가 없다. 공급자가 정해진 Windows 이벤트 ID와 Linux 시스템 서비스의 `warning` 또는 `error`만 연결할 수 있다. 일반 메시지, 하트비트, 중계 로그, macOS 하위 시스템 이름은 서명된 호스트 경보로 승격하지 않는다.

역할 또는 장비 세대가 바뀌거나 최근 삭제한 ID가 다시 올라오면 이전 인증서도 거부한다. 서버에 새 소속이 반영된 뒤 클라이언트 인증서의 유효 시작 시각을 확인해 다시 발급한다. 송신기와 제품의 작업 검사기는 각자 전용 인증서를 사용한다. 폐기한 키는 조직의 PKI 절차로 별도로 철회한다.

현장 작업을 연결하려면 [역할별 검사기 설정](managed-gates.ko.md)에서 `host-audit` 그룹이 포함된 명부를 사용한다. [로컬 파일 읽기 실험](../benchmarks/results/host-gate.json)에서는 합성 Windows XML과 독립된 네트워크 시험 신호가 같은 장비에 들어왔을 때 해당 앱의 읽기만 거부했다. 두 번째 장비는 계속 읽을 수 있었다. 이 실험은 운영체제 전체의 파일 접근을 제어하지 않는다.

## 4. 상태 해석

| 상태 또는 수치 | 의미 |
|---|---|
| `awaiting_agent` | 명부 또는 발신자 목록에는 있지만 아직 유효한 보고가 없는 장비 |
| `idle` | 읽기와 수신은 정상이며 이번에 새 이벤트가 없음 |
| `reader_unavailable` | 선택한 입력의 권한, 채널 존재 여부, 수집 명령과 응답 크기를 확인해야 함 |
| `audit_gap` | 입력 한도 초과 또는 장시간 전송 중단으로 일부 구간이 불완전함 |
| `agent_stale` | 마지막 장비 보고 이후 `max_age` 경과. 기본 120초 |
| `reporting_hosts` | 최근 보고를 받은 장비 수. 읽기 장애가 있는 장비도 따로 보고함 |
| `catalog_events`, `recent_gate_checks` | 실제 이벤트를 확인한 자산 수와 실제 정책 검사를 확인한 자산 수. 조용한 장비의 하트비트는 작업 검사가 아님 |

송신기는 첫 실행에 최근 300초를 확인하고, 다음부터 수신 확인을 마친 지점에서 10초를 겹쳐 읽는다. 오래 지연된 기록, 접근할 수 없는 로그, 영속화되지 않은 기록은 빠질 수 있다. 운영체제별 활성 입력에 최대 512개를 균등 배분한다. 한도를 넘기는 채널에는 더 짧은 전송 주기와 좁은 범위를 사용한다. Windows에서 공급자 범위를 좁히려면 `provider`를 지정한다.

수신 확인을 받지 못하면 같은 묶음을 재전송한다. 수신기는 동일 장비의 최근 묶음 식별자를 확인해 중복 집계를 막는다. 한 장비당 5분에 최대 64개 묶음, 그룹당 미처리 최대 32,768개, 한 번에 최대 128개 장비를 처리한다. `host_pending`이 남아 있으면 대기열을 계속 처리한다. 그룹 기본 한도는 512대이고 `--member-limit`으로 4,096대까지 지정할 수 있다. 전체 관찰 홈의 자산 한도는 4,096개다.

[Windows](../benchmarks/results/host-windows.json)와 [Ubuntu](../benchmarks/results/host-linux.json)는 일회용 GitHub 실행기에서, [macOS](../benchmarks/results/host-macos.json)는 로컬에서 실제 OS 로그로 시험했다. [명부 규모 시험](../benchmarks/results/host-audit.json)은 합성 장비 4,096대와 디스크 저장소를 사용했다. [실험 범위와 재현 방법](inventory-labs.md)을 함께 확인한다.

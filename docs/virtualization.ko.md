# Linux QEMU 가상 머신 자동 등록과 권한 검사

[English](virtualization.md) · [현장 검사기 설정](managed-gates.ko.md) · [실제 VM 시험](../benchmarks/results/virtualization-lab.json) · [등록 성능](../benchmarks/results/virtualization.json)

`immunity onboard`에서 **10번**을 고른다. 승인된 호스트에 새 VM이 생기면 수집기가 다음 주기에 발견한다. 게스트 내부에 에이전트를 넣거나 대마다 인증서를 발급할 필요가 없다. VM 안의 애플리케이션과 호스트의 다른 관리 경로는 별도 연동이 필요하다.

## 1. 읽기 전용으로 시작하기

관리 대상 Linux 호스트에서 수집기에 libvirt 시스템 소켓의 읽기 권한만 준다. 수집기 Python에서 `python -I -c "import libvirt"`가 성공해야 한다. 배포판의 `python3-libvirt`를 쓴다면 해당 모듈이 보이는 인터프리터를 이용한다. 마법사는 새 비공개 폴더에 초안을 쓴다. 아래 마지막 명령부터 주기적으로 갱신한다.

```bash
immunity onboard libvirt-config office guests .immunity/vm-observe --prefix team-
immunity onboard libvirt-check .immunity/vm-observe/inventory.json
immunity --home .immunity/vm-observer onboard connect .immunity/vm-observe/inventory.json --interval 10
```

`libvirt-check`는 로컬 `qemu:///system`에서 이름 접두사가 일치하는 VM의 가명 ID, 상태와 영구 정의 여부를 표시한다. VM 이름은 세대 비교용으로 해시한다. XML, 디스크, 화면과 게스트 내부 데이터는 읽지 않는다. 조회 제한 시간은 12초이고 필터 적용 전 최대 4,096대다. 이름과 영구 정의 여부가 바뀌거나 삭제 후 재등록되면 이전 검사 기록을 그대로 쓰지 않는다. 같은 UUID와 이름을 수집 사이에 재사용하면 교체를 인식하지 못할 수 있다.

관리자 목록과 대조한다. [libvirt 접근 제어](https://libvirt.org/acl.html)에 따라 조회 결과에서 일부 VM이 빠질 수 있다. 동일 그룹에서 읽기 권한을 축소하면 목록에서 빠진 VM을 제거로 판단할 수 있다. 명시적인 조회 실패나 중복 UUID가 있으면 기존 목록을 보존하고 해당 소스의 허용 명부를 비운다.

## 2. 지정 그룹의 작업을 실행 전에 확인하기

관리자가 호스트 전체와 대상 운영 그룹을 승인한 경우에만 진행한다. 이름은 바뀔 수 있으므로 `--prefix`로 차단 규칙을 만들 수 없다. 예시는 별도 시범 호스트의 `operators` 그룹으로 한정한다. 주소와 인증서는 조직이 발급한 값으로 교체한다. `host.pem`은 전용 클라이언트 인증서 한 장이다. 전용 CA와 사이트에서 허용하는 DNS SAN 하나를 사용한다.

```bash
immunity onboard libvirt-config office guests .immunity/vm-guard \
  --all-domains --channel machines --zone compute --node office \
  --endpoint https://gate.example.invalid:9443 --client-cert host.pem \
  --unix-group operators --permission suspend --permission start \
  --permission screenshot --permission snapshot --permission delete \
  --signal suspend --signal delete
cd .immunity/vm-guard
immunity onboard libvirt-check inventory.json
immunity onboard fleet-config inventory.json collector.json --site office=machines --guard office
```

`--permission`으로 검사할 [libvirt 도메인 권한](https://libvirt.org/aclpolkit.html)을 고른다. `--signal`로 그중 현장 정책에 증거로 넣을 요청을 하나 이상 선택한다. 하나의 [작업](https://libvirt.org/html/libvirt-libvirt-domain.html)이나 [스냅샷 API](https://libvirt.org/html/libvirt-libvirt-domain-snapshot.html)가 여러 권한을 확인할 수 있다.

| 현장 정책 대상 | 선택 가능한 권한 | 요청을 증거로 쓸 때 |
|---|---|---|
| `virtualization.configure` | `start`, `stop`, `reset`, `suspend`, `migrate`, `write` | `virtualization.configuration` |
| `virtualization.console` | `screenshot`, `open-graphics`, `open-device`, `send-input` | `virtualization.console` |
| `virtualization.snapshot` | `snapshot`, `checkpoint` | `virtualization.snapshot` |
| `virtualization.delete` | `delete` | `virtualization.configuration` |

1. [현장 설정 안내](managed-gates.ko.md)에 따라 키를 분리해 주입하고 `inventory.json` 최상위에 `"forward":"collector.json"`을 추가한다. 승인된 `site.json`과 서명한 배포 정책에 선택한 대상을 포함한다. 인증서, 키와 상태 파일을 저장소에 올리지 않는다.
2. 아래 두 프로세스를 별도로 실행한다. `fleet-gate-config`의 기본 바인딩은 루프백이다. 예시 주소가 원격이라면 허가된 내부 인터페이스에 `--listen`을 지정하고 전용 교환 경로를 준비한다. 독립 신호는 별도 인증서와 출처를 `--sensors`로 연결한다.

```bash
immunity --home OBSERVER onboard connect inventory.json --interval 10 --require-gates
```

```bash
immunity onboard fleet-gate-config inventory.json site.json office.json \
  --exchange OBSERVER/connections --cert server.pem --key server.key \
  --client-ca workload-ca.pem --dns-suffix admission.example.invalid --port 9443
immunity --home OFFICE control --config office.json fleet-serve
```

3. 중계기 계정 `di-relay`가 읽을 수 있게 `/etc/dynamic-immunity/libvirt/guests/`에 검토한 `worker.json`, `client.pem`, 소유자 전용 `client.key`와 `site-ca.pem`을 둔다. 공개 인증서의 지문과 설정 해시를 대조한다. `di-libvirt-guests.service`의 실행 파일 경로, 그룹, 런타임 폴더를 확인한 후 관리자가 설치한다. 전용 소켓으로 `polkitd`의 프로세스 UID를 확인한다. 인증서를 바꾸면 설정과 현장 등록을 함께 갱신하고 재시작한다.
4. 먼저 복구 가능한 별도 관리자 세션을 확보한다. 담당 데몬의 `access_drivers = ["polkit"]` 적용 여부를 확인한다. 검토한 `di-libvirt-guests.py`를 `/usr/local/libexec/`에, `00-di-libvirt-guests.rules`를 `/etc/polkit-1/rules.d/`에 둔다. 파일과 상위 경로는 관리자가 관리하며 `polkitd`가 보조 프로그램을 읽을 수 있어야 한다. [polkit 규칙 순서와 인증 캐시](https://www.freedesktop.org/software/polkit/docs/latest/polkit.8.html)를 검토한다. 더 먼저 허용하는 규칙이나 캐시된 허가가 있으면 검사가 생략될 수 있다. 시험용 `90-fixture.rules`는 격리 시험에만 쓴다.
5. 권한 요청에서 사용자와 VM UUID가 현장으로 전달된다. 현장은 호스트 인증서 지문, 채널, 권한, 서명한 명부와 정책을 대조한다. 통과하면 기존 권한 판단을 계속한다. 미등록, 30초 명부 만료, 중계기 중단과 시간 초과 시 해당 작업은 거부된다. 동기 호출이므로 부하와 다른 승인 요청 지연을 점검한다. 되돌릴 때는 관리자가 추가한 규칙을 먼저 철회하고 기존 권한 동작을 확인한 뒤 중계기를 중지한다.

## 3. 자동 등록, 검사와 학습 자료 구분하기

`immunity --home OBSERVER onboard connections --history`에서 `guests`, `guests_running`, `guests_paused`, `guests_crashed`와 최근 권한 검사 확인서가 있는 `guests_checked`를 비교한다. `systems[].gate.targets`에서 실제 검사 대상을 확인한다. 이 값은 요청이 끝까지 실행됐다는 보장이 없다.

중앙 공유는 기본으로 꺼져 있다. 승인 후 초안 생성 시 `--share-attempts`를 추가하면 현장 큐에 가명화한 시도를 최대 4,096건 보관한다. 128건씩 원본 인증 코드와 세대를 검증하고 `connections/central.jsonl`에 동기화한 후 수신을 확인한다. 중앙 수집기는 이 파일을 별도로 소비한다. `guest_attempts`는 이번 회차 기록 건수다. `guest_pending`, `guest_delivery_errors`, `guards[].guest_feedback.lost`를 함께 본다. 대기 시간이 5분을 넘거나 큐가 가득 차면 손실이 생길 수 있다. 공격 여부와 결과를 판정할 때는 독립적인 근거를 사용한다. 시도 자체를 학습 정답이나 배포 승인으로 취급하지 않는다.

## 4. 격리 시험 재현하기

x86-64 Linux의 일반 계정에서 Docker와 QEMU를 준비한다. 외부 네트워크는 이미지 구성 시 패키지 설치에만 필요하다. 시험은 NIC와 호스트 디렉터리 공유 없이 메모리에서 실행된다.

```bash
docker build -f .github/virtualization/Dockerfile --output type=local,dest=.immunity/vm-lab .
python3 scripts/virtualization_lab.py --kernel .immunity/vm-lab/kernel --initramfs .immunity/vm-lab/initramfs
PYTHONPATH=src python3 benchmarks/virtualization.py --size 4096 --rounds 5
```

[실제 시험](../scripts/guest_libvirt.py)은 QEMU VM 3대에서 일시 정지, 스냅샷, 시험 화면 캡처와 정의 삭제 결과를 다시 읽었다. 현장이 통과시킨 시작 요청도 기존 정책이 거부했다. 네트워크 신호와 승인 자료, 시간 경과는 시험용이다. 중첩 소프트웨어 에뮬레이션에서 일시 정지 명령 3회씩의 중앙값은 기본 176.62ms, 중계기 적용 시 515.45ms였다. 별도 [모의 목록 4,096대 측정](../benchmarks/results/virtualization.json)은 저장과 서명을 포함해 갱신 5회 중앙값 151.401ms였다. 이 측정에는 libvirt 호출과 작업 검사 시간이 빠져 있다.

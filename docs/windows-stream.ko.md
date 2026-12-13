# Windows에서 기존 업무 프로그램 자동 등록하기

[English](windows-stream.md) · [공통 설정과 승인 절차](stream-access.ko.md) · [연동 현황](coverage.ko.md) · [Windows 실측](../benchmarks/results/windows-stream.json)

Windows에서도 `immunity onboard`의 **13번**으로 만든 명부와 `stream-agent`를 사용한다. 에이전트가 해당 기기 인증서에 허용된 서비스마다 Windows 명명된 파이프 하나를 연다. 앱은 현재 로그인 세션에서 파이프 이름을 조회해 접속한다. 현장 서버는 기존 세션도 재검사한다.

```mermaid
flowchart LR
    I["서명된 명부"] --> G["현장 서버"]
    G -->|"승인된 이름과 세대"| A["Windows 에이전트"]
    U["mysql.exe 또는 .NET"] <-->|"로그인 세션 전용 파이프"| A
    A <-->|"상호 TLS"| G
    G <-->|"실행 파일·계정 대조"| M["Windows MySQL"]
    G <-->|"기존 채널"| B["TLS 서비스 · Unix 소켓"]
```

## 1. 접속 경로 선택

현장 서버와 기기 에이전트는 다른 호스트에서 실행할 수 있다. Windows 앱은 로컬 파이프를 지원해야 한다. 별도 Windows 드라이버나 전역 TCP 포트를 설치하지 않는다. 같은 로그인 세션에 있는 프로그램은 같은 접근 범위를 공유한다. 서로 다른 사용자를 구분하려면 각 사용자의 로그인 세션과 인증서를 분리한다.

[13번 운영 가이드](stream-access.ko.md)의 `plan.json`에서 Windows의 로컬 MySQL을 연결하려면 `channels.sales`에 다음 형태를 넣는다. 계정 SID와 실행 파일 경로는 운영자가 검증한 값으로 지정한다. 예시 값은 시험용이다.

```json
{
  "windows_pipe": "company-{service}",
  "server_image": "C:\\Program Files\\MySQL\\MySQL Server 8.4\\bin\\mysqld.exe",
  "server_sid": "S-1-5-80-12345-23456-34567-45678-56789"
}
```

`billing`의 현장 목적지는 `\\.\pipe\company-billing`이다. 현장 프로세스는 연결된 파이프의 [서버 PID](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-getnamedpipeserverprocessid), [실행 경로](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-queryfullprocessimagenamew)와 Windows 계정 SID를 대조한다. 일치하지 않거나 토큰 조회 권한이 없으면 앱 데이터를 전달하지 않는다. 실행 파일과 상위 폴더의 쓰기 권한을 제한한다. 이 검사는 바이너리 서명을 검증하지 않는다.

현장 호스트가 Linux라면 기존 Unix 소켓이나 상호 TLS 목적지를 사용한다. Windows 현장에 위 채널을 배포하면 현장에도 `windows` 선택 의존성이 필요하다. 키와 인증서는 현재 계정, SYSTEM, 로컬 관리자 이외의 계정에 접근이 허용되지 않는 로컬 전용 폴더에 둔다. 동일한 Windows 계정으로 여러 로그인 세션을 사용한다면 폴더와 인증서를 각각 분리한다.

## 2. 기기 등록

관리자는 [공통 구성](stream-access.ko.md)에서 `--reader east.pem=sales`처럼 클라이언트 인증서와 허용 채널을 고정한다. 목록 공개를 승인한 채널에만 해당 기기를 포함한다. `stream-agent-profile`로 발급한 전용 프로필과 검토된 해시를 전달한다. 기존 인증서 변경은 다시 승인한다.

검증된 저장소에서 전용 가상환경을 활성화하고 PowerShell로 새 기기 폴더를 준비한다.

```powershell
python -m pip install '.[windows]'
$agent = Join-Path $env:LOCALAPPDATA 'DynamicImmunity-Office'
immunity onboard stream-windows-init $agent
```

생성된 `tls` 폴더에 승인한 `client.pem`, `client.key`, `gateway-ca.pem`을 설치한다. 키는 해당 기기의 전용 인증서 발급 절차로 관리한다. `profile.json`과 검토한 프로필 해시는 별도 경로로 대조한다. 예시에서 `DI_PROFILE_DIGEST`는 해시를 담는 환경변수다.

```powershell
immunity onboard stream-agent "$agent\profile.json" $agent --tls-dir "$agent\tls" --sha256 $env:DI_PROFILE_DIGEST --interval 5
```

같은 계정의 다른 창에서 현재 서비스 이름을 조회한다.

```powershell
$agent = Join-Path $env:LOCALAPPDATA 'DynamicImmunity-Office'
$endpoint = immunity onboard stream-endpoint $agent billing --sha256 $env:DI_PROFILE_DIGEST | ConvertFrom-Json
if ($LASTEXITCODE -ne 0 -or $endpoint.stage -ne 'listed') { throw '서비스 경로를 확인할 수 없습니다.' }
$endpoint.pipe
```

`$endpoint.name`은 MySQL의 `--protocol=PIPE --host=. --socket`에서 쓰는 짧은 이름이다. `$endpoint.pipe`는 전체 Windows 경로다. 제품 계정 인증과 원래의 권한 검사를 유지한다. 프로그램이 새로 접속할 때마다 현재 값을 읽는다. 경로를 영구 DSN에 고정하지 않는다.

## 3. 사용 범위와 장애 복구

- [Windows 로그인 SID와 파이프 권한](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights)을 적용한다. 명부의 실명을 파이프 이름에 사용하지 않는다. 원격 파이프 연결은 거부한다. 실행 중 같은 사용자 폴더에 다른 에이전트를 시작할 수 없다.
- 기기에는 현장 접근 프로필과 전용 TLS 자재만 전달한다. `endpoints.json`은 서비스 이름과 임시 파이프 이름을 포함한다. 개인 폴더를 공유하거나 공개 저장소에 커밋하지 않는다.
- 유효한 명부에서 삭제가 확인되거나 승인 범위가 바뀌면 기존 파이프를 닫는다. 목록을 읽지 못하면 로컬 경로를 철회하고 복구 후 다시 만든다. 명부 전체가 비면 장비 기록을 보존하되 접근 권한을 철회한다.
- 종료할 때 Ctrl+C를 사용한다. 원래 앱 연결 설정을 보관하고, 문제가 생기면 신규 접속을 멈추고 검토된 이전 구성으로 복구한다. 이미 실행한 업무의 재시도 안전성은 제품에서 확인해야 한다.
- Windows Server 2025의 CPython 3.10과 3.14 기본 Proactor 이벤트 루프를 시험했다. CPython 내부의 비동기 파이프 인터페이스를 사용하므로 다른 런타임은 먼저 검증해야 한다.

[시험 코드](../scripts/windows_stream_lab.py)는 일회용 로컬 MySQL 인스턴스와 `mysql.exe` 두 개를 사용한다. 한 위험 신호를 보낸 뒤 실제 MySQL 세션 목록과 다른 클라이언트의 연결 ID를 대조한다. 목록 장애와 확정 삭제, 재등록, 읽기 계정의 쓰기 거부도 확인한다. [별도 테스트](../tests/test_windows_pipes.py)는 .NET 클라이언트의 데이터 송수신, 다른 로그인 SID에 대한 OS 거부와 백엔드 계정·경로 불일치를 다룬다. 운영 AD 도메인, 별도 물리 장비의 동시 사용자, SQL Server, RDP와 TCP 전용 앱은 해당 시험에 포함하지 않았다.

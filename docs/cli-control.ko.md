# `immunity control` · 기업 정책

[English](cli-control.md) · **한국어** · [Dynamic Immunity](../README.ko.md) · [사용 설명서](README.ko.md) · [CLI 레퍼런스](cli.ko.md) · [onboard](cli-onboard.ko.md)

수집기, 독립 검토자, 배포자와 현장 노드는 서로 다른 홈을 사용합니다. 신뢰한 JSON 파일을 쓰려면 하위 명령 앞에 `--config FILE`을 둡니다. 생략하면 해당 홈의 `control` 설정을 읽습니다. 서명이나 설치 전 [기업 정책 설정](enterprise.ko.md)을 확인하세요.

```text
immunity [--home HOME] control [--config FILE] OPERATION [ARGUMENTS] [OPTIONS]
immunity control publish --help
```

대괄호는 선택 인자, 중괄호는 선택 가능한 값, 말줄임표는 추가 인자를 나타냅니다. 명령 끝에 `-h` 또는 `--help`를 붙여 도움말을 봅니다. 표에 적힌 기본값은 명령행 파서 기준이며 선택한 모드에 따라 추가 조건이 있습니다.

| 작업&nbsp;분류 | 명령 바로가기 |
|---|---|
| [서명된 근거](#서명된-근거) | [`collect`](#control-collect) · [`ingest`](#control-ingest) · [`tick`](#control-tick) · [`cases`](#control-cases) · [`baseline-state`](#control-baseline-state) · [`attest-state`](#control-attest-state) · [`inventory`](#control-inventory) · [`timelines`](#control-timelines) · [`review-timeline`](#control-review-timeline) · [`label`](#control-label) · [`learn`](#control-learn) · [`candidate`](#control-candidate) |
| [승인과 배포](#승인과-배포) | [`validate`](#control-validate) · [`request`](#control-request) · [`approve`](#control-approve) · [`publish`](#control-publish) · [`install`](#control-install) · [`probe`](#control-probe) · [`attest`](#control-attest) · [`status`](#control-status) · [`history`](#control-history) · [`actions`](#control-actions) |
| [현장 정책 적용](#현장-정책-적용) | [`serve`](#control-serve) · [`check`](#control-check) · [`fleet-serve`](#control-fleet-serve) · [`fleet-check`](#control-fleet-check) · [`fleet-hook`](#control-fleet-hook) · [`fleet-signal`](#control-fleet-signal) · [`database-serve`](#control-database-serve) · [`libvirt-serve`](#control-libvirt-serve) · [`gerrit`](#control-gerrit) · [`context`](#control-context) · [`opa`](#control-opa) · [`bridge`](#control-bridge) · [`ack`](#control-ack) · [`command-samples`](#control-command-samples) |
| [활성 세션](#활성-세션) | [`session-collect`](#control-session-collect) · [`session-ingest`](#control-session-ingest) · [`sessions`](#control-sessions) · [`session-review`](#control-session-review) · [`session-status`](#control-session-status) · [`session-reconcile`](#control-session-reconcile) |
| [복구](#복구) | [`ticket`](#control-ticket) · [`restore-points`](#control-restore-points) · [`restore-request`](#control-restore-request) · [`restore-review`](#control-restore-review) · [`restore-sign`](#control-restore-sign) · [`restore-worker`](#control-restore-worker) · [`restore-status`](#control-restore-status) |

## 서명된 근거

[관련 안내](enterprise.ko.md) · [명령 목록으로](#immunity-control--기업-정책)

### `control collect`

표준 입력의 JSON 행을 정규화하고 서명합니다.

`immunity control collect SOURCE`

### `control ingest`

표준 입력으로 들어온 서명된 JSON 행을 한 번에 최대 256건 검증합니다.

`immunity control ingest`

### `control tick`

서명된 이벤트를 읽어 사건 처리나 현장 제한을 수행합니다.

`immunity control tick`

### `control cases`

여러 시스템에서 수집한 최근 사건을 확인합니다.

`immunity control cases`

### `control baseline-state`

검토된 목록 배열을 표준 입력에서 읽고 가명 기준과 지문을 출력합니다. [장기 잠복 침투 보호](persistence.ko.md)에서 기준과 수집기를 설정합니다.

`immunity control baseline-state`

### `control attest-state`

관찰 시각과 전체 목록을 읽고 지정 수신자용 인증 자료를 출력합니다.

`immunity control attest-state`

### `control inventory`

마지막 대조 결과와 현재 자료의 유효성을 확인합니다.

`immunity control inventory`

### `control timelines`

현장 제한을 변경하지 않고 과거 연관 기록을 검토합니다.

`immunity control timelines`

### `control review-timeline`

이전에 연결한 기록에 판정을 남깁니다.

`immunity control review-timeline CASE_ID {normal,incident}`

### `control label`

사건을 정상 또는 위험으로 분류합니다.

`immunity control label CASE_ID {normal,incident}`

### `control learn`

담당자가 판정한 사례로 추가 정책을 제안합니다.

`immunity control learn`

### `control candidate`

독립 검토에 사용할 최신 후보를 출력합니다.

`immunity control candidate`

## 승인과 배포

[관련 안내](enterprise.ko.md) · [명령 목록으로](#immunity-control--기업-정책)

### `control validate`

독립 사례로 후보를 평가한 뒤 서명합니다.

`immunity control validate CANDIDATE EVIDENCE KEY`

### `control request`

해시로 대상이 고정된 승인 요청을 발송 대기열에 넣습니다.

`immunity control request PACKET`

### `control approve`

승인된 요청에 추가 서명합니다.

`immunity control approve PACKET IDENTIFIER KEY`

### `control publish`

시험 그룹에 배포하거나 검증 증거와 함께 전체 배포합니다.

`immunity control publish [OPTIONS] APPROVED KEY`

| 옵션 | 동작과 값 |
|---|---|
| `--proof PROOF` | 전체 배포에 필요한 시범 운영 증거 |

### `control install`

검증된 산출물 하나를 설치합니다.

`immunity control install ARTIFACT`

### `control probe`

현장 서비스의 상태와 기존 판정의 유지 여부를 확인합니다.

`immunity control probe [OPTIONS] EVIDENCE`

| 옵션 | 동작과 값 |
|---|---|
| `--unhealthy` | 상태 점검 실패로 기록 |

### `control attest`

성공한 시범 배포의 관찰 결과에 서명합니다.

`immunity control attest KEY`

### `control status`

현장 배포 상태와 직전 처리 시점을 표시합니다.

`immunity control status`

### `control history`

최근 현장 배포와 조치 결과를 조회합니다.

`immunity control history`

### `control actions`

현장의 유효한 제한 내역을 확인합니다.

`immunity control actions`

## 현장 정책 적용

[관련 안내](managed-gates.ko.md) · [명령 목록으로](#immunity-control--기업-정책)

### `control serve`

현장 상태를 감시합니다. 필요하면 로컬 HTTP 인가 서비스도 띄웁니다.

`immunity control serve [OPTIONS]`

| 옵션 | 동작과 값 |
|---|---|
| `--port PORT` | 지정된 클라이언트의 인가 요청을 루프백으로 수신 |
| `--interval INTERVAL` | 반복 실행 간격(초) · 기본값 `1` |

### `control check`

신뢰한 작업을 검사합니다. 거부 시 종료 코드는 1입니다.

`immunity control check [OPTIONS] REQUEST`

| 옵션 | 동작과 값 |
|---|---|
| `--ticket TICKET` | 일회용 복구 권한 제시 |

### `control fleet-serve`

상호 TLS로 서명된 최신 명부와 제품 작업을 대조합니다.

`immunity control fleet-serve [OPTIONS]`

| 옵션 | 동작과 값 |
|---|---|
| `--interval INTERVAL` | 반복 실행 간격(초) · 기본값 `1` |

### `control fleet-check`

로컬 인증서와 표준 입력의 JSON으로 작업을 검사합니다.

`immunity control fleet-check`

### `control fleet-hook`

신뢰한 제품의 콜백을 상호 TLS 검사 지점으로 전달합니다.

`immunity control fleet-hook {git-receive,gerrit-review,jenkins-deploy,linux-open} ARGUMENTS ...`

### `control fleet-signal`

인증서와 표준 입력의 JSON으로 독립 센서의 관찰 결과를 제출합니다.

`immunity control fleet-signal`

### `control database-serve`

검토한 SQL 뷰 계획에 따라 만료가 짧은 직접 접근 권한을 갱신합니다.

`immunity control database-serve --sha256 SHA256 [OPTIONS]`

| 옵션 | 동작과 값 |
|---|---|
| `--sha256 SHA256` | 독립 검토한 입력의 SHA-256 해시 · **필수** |
| `--interval INTERVAL` | 반복 실행 간격(초) · 기본값 `1` |

### `control libvirt-serve`

로컬에서 작업을 거부할 수 있는 polkit 중계기를 실행합니다.

`immunity control libvirt-serve --sha256 SHA256`

| 옵션 | 동작과 값 |
|---|---|
| `--sha256 SHA256` | 독립 검토한 입력의 SHA-256 해시 · **필수** |

### `control gerrit`

Gerrit의 ref-update 또는 commit-received 훅을 동기 실행합니다.

`immunity control gerrit HOOK ...`

### `control context`

로컬 OPA에서 사용할 신원 정보를 인코딩합니다.

`immunity control context REQUEST`

### `control opa`

현재 로컬 OPA 번들을 빌드합니다.

`immunity control opa PATH`

### `control bridge`

현장 브리지가 적용할 상태에 서명해 저장합니다.

`immunity control bridge PATH`

### `control ack`

로컬 브리지의 실행 결과를 기록합니다.

`immunity control ack IDENTIFIER {applied,failed}`

### `control command-samples`

검토를 위해 분류 전 명령 표본을 비공개로 읽습니다.

`immunity control command-samples [OPTIONS] CHANNEL`

| 옵션 | 동작과 값 |
|---|---|
| `--limit LIMIT` | 최대 표시 건수 · 기본값 `100` |

## 활성 세션

[관련 안내](sessions.ko.md) · [명령 목록으로](#immunity-control--기업-정책)

### `control session-collect`

중앙 수집기용 활성 세션 근거에 서명합니다.

`immunity control session-collect SOURCE`

### `control session-ingest`

빈 목록을 포함해 중앙 수집기용 세션 스냅샷을 검증하고 수신합니다.

`immunity control session-ingest SOURCE`

### `control sessions`

세션 명부를 관찰하거나 명시적으로 승인한 대응 작업을 처리합니다.

`immunity control sessions [OPTIONS]`

| 옵션 | 동작과 값 |
|---|---|
| `--interval INTERVAL` | 반복 간격. 최소 5초 |

### `control session-review`

특정 세션에 대한 요청을 로컬에서 확인합니다.

`immunity control session-review [OPTIONS] IDENTIFIER`

| 옵션 | 동작과 값 |
|---|---|
| `--match-actor` | 표준 입력의 작업자 신원 대조 |

### `control session-status`

최근 세션 조치 결과를 가명으로 표시합니다.

`immunity control session-status`

### `control session-reconcile`

결과가 불확실한 조치를 표준 입력의 정확한 신원으로 다시 확인합니다.

`immunity control session-reconcile IDENTIFIER`

## 복구

[관련 안내](recovery.ko.md) · [명령 목록으로](#immunity-control--기업-정책)

### `control ticket`

일회용 복구 권한을 발급합니다.

`immunity control ticket REQUEST KEY`

### `control restore-points`

지정한 복구 작업에 사용할 수 있는 스냅샷을 확인합니다.

`immunity control restore-points JOB`

### `control restore-request`

표준 입력의 작업자 정보로 격리 경로에 복원을 요청합니다.

`immunity control restore-request [OPTIONS] JOB`

| 옵션 | 동작과 값 |
|---|---|
| `--snapshot SNAPSHOT` | 복구 가능한 전체 스냅샷 ID. 생략 시 가장 최근 항목 선택 |

### `control restore-review`

로컬 복구 계획과 승인 내역을 확인합니다.

`immunity control restore-review IDENTIFIER`

### `control restore-sign`

검토된 승인 건에 오프라인으로 서명합니다.

`immunity control restore-sign --digest DIGEST REVIEW KEY`

| 옵션 | 동작과 값 |
|---|---|
| `--digest DIGEST` | 검토한 계획의 해시 · **필수** |

### `control restore-worker`

별도 승인을 받은 복구 작업을 처리합니다.

`immunity control restore-worker [OPTIONS]`

| 옵션 | 동작과 값 |
|---|---|
| `--interval INTERVAL` | 반복 실행 간격(초) |

### `control restore-status`

복원 요청과 결과 검증 이력을 확인합니다.

`immunity control restore-status`

---

[사용 설명서](README.ko.md) · [설치와 배포](deployment.md) · [보안 신고](../SECURITY.md)

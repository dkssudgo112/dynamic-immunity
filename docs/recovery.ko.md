# 백업 저장소 연결과 승인한 파일 복원

[English](recovery.md) · [자산 목록 연결](inventory.ko.md) · [기업 방어 정책](enterprise.ko.md) · [시험 범위](inventory-labs.md)

어제 백업이 끝났다는 기록이 있어도 필요한 파일이 복원되는지는 별도로 확인해야 한다. Dynamic Immunity는 세 가지 결과를 분리한다.

| 운영자가 확인할 내용 | 근거 | 한계 |
|---|---|---|
| 예약과 백업이 최신인가 | Restic 저장소 목록, Velero의 예약·백업·복구 리소스 | 컨트롤러 상태만으로 저장 데이터의 무결성을 확인할 수 없다 |
| 원하는 시점의 파일을 읽을 수 있는가 | 지정한 Restic 표본의 바이트 수와 SHA-256 비교 | 표본 외 파일과 업무 데이터의 의미는 미확인 |
| 복구 담당자가 승인한 파일을 실제로 꺼냈는가 | 새 격리 폴더에 쓴 후 다시 읽어 확인한 `verified` 기록 | 운영 서비스 교체·네트워크 전환·저장소 불변성은 별도 절차 |

## 1. 저장소 한 곳에서 여러 백업 대상 찾기

다음 명령은 권한을 제한한 전용 디렉터리에서 실행한다. 예시의 호스트와 해시를 실제 운영자가 확인한 값으로 바꾼다. 공개 저장소에는 계정, 원본 경로, 호스트명, 설정, 서명 키와 복원 결과를 넣지 않는다.

1. 신뢰하는 관리자가 설치한 [Restic](https://github.com/restic/restic/releases/tag/v0.20.0) 실행 파일의 절대 경로를 `DI_RESTIC_BIN`에, 배포본을 검증한 뒤 확보한 **압축 해제 후** 실행 파일의 SHA-256을 `DI_RESTIC_SHA256`에 설정한다. 실행 파일과 상위 경로를 서비스 계정이 교체할 수 없게 한다.
2. 비밀 관리 시스템에서 `DI_PRODUCT_BACKUP`에 저장소 암호를 주입한다. 각 비밀 값은 32바이트 이상이다. 로컬 저장소에는 읽기 전용 마운트를 사용한다. 예를 들어 `source.json`은 `{"repository":"mount/team","password_env":"DI_PRODUCT_BACKUP"}`이다. 상대 경로는 설정 파일 옆에서 시작한다.
3. [Restic REST 서버](https://restic.readthedocs.io/en/stable/030_preparing_a_new_repo.html)를 사용할 때는 아래 설정을 대신 쓴다. `DI_PRODUCT_STORE` 값은 `사용자:암호` 형식의 전용 계정이며 저장소 암호와 분리한다. 서버나 앞단에서 읽기만 허용한다. 사설 CA가 없으면 `ca`를 생략한다.

```json
{
  "origin": "https://archive.example.invalid:8443",
  "repository": "team/vault",
  "key_env": "DI_PRODUCT_STORE",
  "password_env": "DI_PRODUCT_BACKUP",
  "ca": "storage-ca.pem"
}
```

```bash
umask 077
immunity onboard restic-draft office vault source.json inventory.json --tag managed --max-age 86400
immunity --home observer onboard connect inventory.json
immunity --home observer onboard connections --history
```

최초 조회에서 읽은 저장소 ID가 `inventory.json`의 `source.id`로 고정된다. 기존 운영 기록과 대조한 뒤 사용한다. 기존 파일을 덮어쓰지 않는다. 정해진 태그에서 새로운 호스트나 원본 경로 묶음이 발견되면 다음 조회에 자동 등록한다. 호스트와 정렬한 원본 경로 목록의 해시, 저장소 ID, 조직과 그룹으로 자산을 구분한다. 호스트 변경이나 경로 변경은 새 자산이다. 이름이 사라지면 기존 자산은 누락으로 유지한다. 의도적 폐기 후에는 별도 검토를 거쳐 새 그룹으로 이관한다.

전송은 인증서 검증을 거친 HTTPS와 고정 경로를 사용한다. 로컬 Restic 프로세스는 임시 루프백 포트를 거친다. 중계기는 GET·HEAD만 전송하고 다른 주소로 이동하지 않는다. 캐시와 잠금을 쓰지 않으므로 저장소 정리 작업과 동시에 실행하지 않는다. 단일 명령 제한은 45초, 목록은 16 MiB와 16,384개 스냅샷, 원격 연결 한 번의 전송량은 2 GiB다. 대규모 환경은 태그와 수집기를 나눈다.

## 2. 표본을 검증하고 복구 설정 만들기

다음 `grants.json`은 사전에 확인한 백업 명부다. `hostname`과 `paths`는 백업 당시 기록과 같아야 한다. `files`의 키는 격리 폴더에 쓸 **로컬 이름**이고 `path`는 [스냅샷 내부의 파일 경로](https://restic.readthedocs.io/en/stable/050_restore.html)다. 아래 예는 내용이 정확히 네 바이트인 `test`의 SHA-256이다. 매번 바뀌는 파일은 독립적으로 관리한 시점별 체크섬을 사용한다. 저장소가 반환한 값으로 기준을 자동 교체하지 않는다.

```json
{
  "ledger": {
    "catalog": "vault", "hostname": "db-a", "paths": ["/srv/orders/marker"],
    "max_age": 172800, "sample": "marker", "interval": 3600,
    "files": {
      "marker": {"path": "/marker", "size": 4,
                 "sha256": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"}
    }
  }
}
```

```bash
immunity onboard restic-config inventory.json grants.json checked.json
immunity --home observer onboard connect checked.json --interval 300
```

`restic-config`는 저장소에 접속하지 않고 새 설정과 작업별 자산 ID를 만든다. 지정한 자산이 한 번도 나타나지 않아도 누락으로 보고한다. 표본은 메모리에서만 대조하고 별도로 저장하지 않는다. 한 그룹은 표본 64개까지 등록하고 조회마다 오래 기다린 두 건까지 검사한다. 같은 스냅샷과 같은 설정일 때만 60초~7일의 검사 간격을 재사용한다. 새 스냅샷은 새 검증이 필요하다.

| 상태 | 확인할 조치 |
|---|---|
| `catalog_error` | 인증, 권한, 저장소 ID, 목록 일관성과 크기를 점검한다. 기존 자산은 유지한다 |
| `snapshot_missing`, `snapshot_regressed` | 대상 경로 변경·백업 누락·최근 기록 소실을 확인한다. 같은 저장소와 태그에서 표본 설정을 바꿔도 이전 최신 시점을 보존한다 |
| `stale`, `backup_expired` | 백업 간격과 만료 기준을 확인한다 |
| `sample_pending`, `sample_failed` | 다음 검사 순서, 독립 체크섬, 파일 형식과 읽기 권한을 확인한다 |
| `schedule_paused`, `schedule_missing`, `backup_failed`, `restore_failed` | 담당자가 제품에서 예약과 최근 실패 원인을 대조한다 |

상태 변화는 [알림 설정](../README.ko.md#알림과-승인)을 따른다. `onboard connections --history`는 최근 256회와 90일의 일별 합계를 보여준다. `backup_attempts`는 실제 표본 검사 시도 수다. `backup_verified`는 해당 조회에서 유효한 표본 검증 수다. 일별 합산하면 같은 표본이 여러 번 포함된다. `backup_failed`는 표본 실패, `backup_job_failures`와 `restore_job_failures`는 제품의 작업 실패다. `observing`과 검사 지점이 실제로 동작한 횟수는 별개다.

## 3. 복구할 시점과 파일을 지정해 격리 복원하기

복구는 POSIX 전용이다. 현장 홈과 관찰자 홈을 분리한다. `site.json`에는 [기존 현장 신뢰 설정](enterprise.ko.md#설치와-데이터-계약)의 `tenant`, `node`, 같은 이름의 `audience`, `canary`, 다섯 역할의 서로 다른 Ed25519 공개키 `keys`, `identity_env`와 `backup.restore`를 이미 허용한 `targets`가 필요하다. 중앙 노드나 시범 노드는 사용할 수 없다. 작업자는 서명 개인키를 보유하지 않는다.

```bash
mkdir -m 700 quarantine exchange
immunity onboard restic-config inventory.json grants.json standby.json --restore-site site.json restore.json
immunity --home dr control --config restore.json restore-points ledger
immunity --home dr control --config restore.json restore-request ledger --snapshot "$SNAPSHOT" < actor.json
immunity --home dr control --config restore.json restore-review "$ID"
```

- `actor.json`은 신뢰하는 현장 호출자가 인증한 주체를 `{"actor":"operator-id"}` 형식으로 전달한다. 셸 직접 사용 권한을 제한한다. 이 입력만으로 인증되지 않는다.
- `restore-points`는 작업의 `max_age` 이내에서 최근 100건까지 표시한다. `--snapshot`은 전체 ID를 사용한다. 생략하면 요청 시점의 최신 ID에 고정한다. 승인 중 새 백업이 생겨도 바뀌지 않는다. 해당 스냅샷이 사라지면 중단한다.
- `ID`는 복구 요청 결과의 `id`다. 담당자가 현장 검토 화면과 알림의 작업·대상·시각·파일 수를 확인한 뒤 설정된 승인 채널이나 `immunity --home dr approvals approve "$ID" --by "$REVIEWER"`로 결정한다. 기한은 최대 30분이다. 거절이나 만료는 복원을 시작하지 않는다.

승인 후 현장에서 새로 검토 자료를 내보낸다.

```bash
immunity --home dr control --config restore.json restore-review "$ID" > review.json
```

별도의 복구 담당자는 독립 경로로 대조한 검토 자료의 `digest`, 대상 시점, 조직·현장·파일의 크기와 해시를 확인한다. 서명 장비의 `trust.json`은 직접 관리하는 `tenant`, `node`, `canary`, `keys`, `targets`를 사용한다. 저장소 로그인 정보는 필요 없다.

```bash
immunity control --config trust.json restore-sign review.json "$RECOVERY_KEY" --digest "$REVIEW_DIGEST" > proof.json
```

현장 담당자는 검증된 전달 경로로 서명 결과만 받아 `exchange/$ID.json`에 원자적으로 게시한다. 서명의 수명은 최대 120초다. 아래 작업자는 미리 실행해 둘 수 있다. `--interval`을 생략하면 한 번만 처리한다.

```bash
immunity --home dr control --config restore.json restore-worker --interval 5
# 별도 터미널
immunity --home dr control --config restore.json restore-status
```

한 요청은 일반 파일 1~8개, 합계 256 MiB까지 허용한다. 모든 파일의 크기·해시가 맞아야 새 `quarantine/$ID/`에 쓴다. `verified`는 디스크에서 다시 읽어 확인한 상태다. `claimed`에서 멈추거나 `failed`가 되면 부분 파일이 남을 수 있다. 현장 기록과 폴더를 대조하고 기존 요청의 재사용을 시도하지 않는다. 운영 경로 복사, 파일 실행, 인프라 전환은 이 작업자가 수행하지 않는다. 독립적으로 무결성과 업무 동작을 확인한 뒤 조직의 전환 절차를 따른다.

## 4. Kubernetes의 Velero 작업 관찰

기존 `catalogs` 배열에 필요한 항목만 추가한다. 전용 토큰에는 해당 네임스페이스의 `velero.io` 리소스 중 사용하는 것에만 `list`를 허용한다. `velero`는 `schedules`와 `backups`, `velero-restores`는 `restores`를 읽는다.

```json
[
  {"id":"jobs","kind":"velero","namespace":"velero","max_age":86400,
   "source":{"origin":"https://cluster.example.invalid:6443","key_env":"DI_PRODUCT_DR","ca":"cluster.pem"}},
  {"id":"restore","kind":"velero-restores","namespace":"velero","max_age":604800,
   "source":{"origin":"https://cluster.example.invalid:6443","key_env":"DI_PRODUCT_DR","ca":"cluster.pem"}}
]
```

[예약](https://velero.io/docs/v1.19/api-types/schedule/)마다 `velero.io/schedule-name`으로 연결된 최신 [백업](https://velero.io/docs/v1.19/api-types/backup/)의 상태·완료 시각·만료 시각을 확인한다. 예약과 연결되지 않은 수동 백업은 제외한다. [복구](https://velero.io/docs/v1.19/api-types/restore/)는 작업별로 추적한다. 복구를 자주 실행하지 않는 환경은 관찰 기간을 별도로 조정한다. API 응답에 들어 있는 훅, 경로와 명령은 실행하지 않는다. [실험](../benchmarks/results/velero-lab.json)은 실제 API 서버와 Velero 1.19.0 리소스 정의에 시험용 상태를 넣었다. 볼륨 복원을 검증한 범위는 아니다.

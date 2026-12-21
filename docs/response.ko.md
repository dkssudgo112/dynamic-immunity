# 보안 속보와 평시 점검에서 시작하는 긴급 업데이트

[권고 자동 감시](watch.ko.md)로 신규 권고를 수집하고 독립 검증 후 두 종류의 승인 요청을 준비할 수 있다.

[가상 패치](virtual-patching.ko.md)로 정식 업데이트 전까지 적용할 임시 보호를 별도 승인할 수 있다.

[English](response.md) · [CLI](cli.ko.md#respond) · [사건 연결](../src/dynamic_immunity/feeds/response.py) · [격리 검사](../src/dynamic_immunity/ops/staging.py) · [승인과 배포](../src/dynamic_immunity/ops/response.py)

`immunity respond`는 서비스에 설치된 버전에 해당하는 공개 권고를 찾는다. 소스 검토 결과, 서비스 노출, 보안 도구별 판정을 한 사건에 표시한다. 등록된 배포물로 호환성과 독립 시험을 통과한 뒤 기존 승인 대기열을 사용한다. 담당자가 승인하면 등록한 작업을 실행하고, 배포 직후 검사에 실패하면 이전 버전 복구를 시도한다.

## 키 없이 시험하기

Python 3.10 이상, `venv`, `ensurepip`와 `--dry-run`을 지원하는 pip가 필요하다. 저장소 루트에서 가상 환경에 `python -m pip install .`로 설치한다. 예제의 모든 서비스 파일은 새로 만드는 개인 폴더 안에만 있다. 외부 모델·메신저·실제 서버를 사용하지 않는다. 실습에는 합성 권고와 작은 Python 패키지 두 버전을 쓴다.

```sh
immunity respond demo sample
immunity --home sample respond scan orders --news sample/news.txt
immunity --home sample respond prepare orders --news sample/news.txt
immunity --home sample respond status orders --html before.html
immunity --home sample approvals
```

합성 사례에서 소스 검토 위치 한 곳, 외부 노출 상태, 보안 도구에 연결된 사건 8건을 볼 수 있다. 도구가 이미 탐지한 위험 2건, 확인된 미탐 3건, 근거가 빠진 위험 1건과 정상 2건이다. 다음 명령에서 `APPROVAL_ID`는 위 결과의 `approval`이다. 실습 홈의 계획과 지문을 먼저 확인한다. 승인하면 이 홈의 모의 서비스 파일이 교체된다.

```sh
immunity --home sample approvals show APPROVAL_ID
immunity --home sample approvals approve APPROVAL_ID --by operator
immunity --home sample respond status orders --html after.html
```

`immunity respond demo failure --fail-health`로 다른 폴더를 만들고 위 절차의 `sample`을 `failure`로 바꾸면 두 번째 배포 검사가 실패한다. 새 승인 ID와 새 보고서 파일명을 쓴다. 복구 명령 성공 뒤에도 원래 버전과 파일 지문, 서비스 상태를 확인해야 `recovered`가 된다. `outcome.done=false`는 새 배포가 실패했다는 뜻이다.

## 속보 대응과 정기 실행

- `respond scan [NAME] --news FILE`은 UTF-8 속보에서 CVE, GHSA, PYSEC, MAL 번호만 추출한다. 256KiB, 최대 64개 고유 번호까지 허용한다. `--news -`는 표준입력으로 받는다. URL을 방문하거나 기사 속 명령을 실행하지 않는다. 식별자가 없으면 전체 배포로 확대하지 않고 입력 오류를 반환한다.
- `respond prepare [NAME] --news FILE`은 해당 권고와 실제 버전의 일치를 확인하고 준비된 계획을 바로 시험한다. 이름을 생략하면 등록된 모든 대응 계획을 확인한다. 기사 본문은 모델이나 승인 대기열에 전달하지 않는다. 이 명령은 알림과 승인 요청을 만들 수 있다.
- `--news`를 생략하면 속보가 없어도 같은 검사를 수행한다. `automatic`은 기본 `off`다. `scan`은 점검만, `prepare`는 시험 후 승인 요청까지 허용한다. 설정을 읽은 `immunity defender run`이 동작해야 한다. 기본 주기는 300초이며 `defender.timers.response`로 조정한다. 외부 뉴스 수집기나 웹훅은 파일 또는 표준입력으로 즉시 점검을 호출할 수 있다.
- `respond status NAME`은 현재 사건과 마지막 조회 결과를 함께 표시한다. `--case ID`는 이전 사건을 전체 사건 지문으로 찾는다. `--html FILE`은 승인 기능이 없는 조회용 사본을 새 파일에 쓴다. 권고 조회 실패를 위험 해소로 처리하지 않는다.
- `update request`로 긴급 계획의 시험을 건너뛸 수 없다. 동일한 계획과 근거로 이미 승인 요청이 있으면 이어서 조회한다. 거부된 계획을 자동 재신청하지 않는다. 검토가 필요한 변경은 계획이나 근거를 갱신해 다시 검증한다.

## 운영자가 등록하는 자료

`respond demo`로 생성된 `config.json`이 실행 가능한 전체 예시다. 운영 환경은 실제 배포 도구, 보호된 파일과 승인 채널을 등록해야 한다. 예제의 `maintain.py`는 모의 서비스 전용이다. 아래는 `updates.orders` 내부의 구성 형태다. 경로와 지문은 각 환경에서 바꾼다.

```json
{
  "watch": {"source": "osv", "ecosystem": "PyPI", "package": "examplepkg"},
  "response": {
    "service": "orders",
    "runtime": "/srv/receipts/orders.json",
    "automatic": "scan",
    "project": {"root": "/srv/orders", "files": ["service.py"]},
    "installed_python": "/srv/orders/site-packages",
    "detections": {"batch": "/srv/triage/window", "links": "/srv/triage/links.json", "scope": "SCOPE_HEX"},
    "baseline": {"file": "/srv/wheels/examplepkg-1.0.0-py3-none-any.whl", "sha256": "CURRENT_SHA256"},
    "release_file": "/srv/ci/release.json",
    "dependencies": [],
    "test": {"file": "/srv/checks/orders.py", "sha256": "TEST_SHA256"},
    "hooks": [{"file": "/srv/ops/release", "sha256": "HOOK_SHA256"}],
    "checks": 3, "interval": 5
  },
  "command": ["/srv/ops/release", "deploy"],
  "verify": ["/srv/ops/release", "health"],
  "rollback": ["/srv/ops/release", "restore"],
  "verify_recovery": ["/srv/ops/release", "check-restored"],
  "timeout": 300
}
```

### 설치 버전과 권고

운영 자산 수집기가 `runtime` 파일을 갱신한다. 예시는 `{"service":"orders","observed":1797778800,"ecosystem":"PyPI","package":"examplepkg","version":"1.0.0","sha256":"CURRENT_SHA256","exposure":"external"}`이다. `observed`는 Unix 초 정수다. 15분보다 오래됐거나 미래인 관찰, 다른 서비스와 패키지는 거부한다. `exposure`는 `external`, `internal`, `isolated`, `unknown` 중 하나다. 미확인은 승인을 보류한다. 노출은 운영자가 제공한 관찰이며 외부에서 직접 포트를 검사하지 않는다. 선택 항목 `installed_python`을 지정하면 설치 메타데이터의 버전도 일치해야 한다.

기본 경로는 [OSV 버전별 조회](https://google.github.io/osv.dev/post-v1-querybatch/)와 세부 권고다. 패키지명, 생태계, 현재·후보 버전이 외부로 전송된다. `feeds.osv_enabled=false`인 경우 자동 외부 조회가 없다. 분리 환경에서는 `response.record`에 검토한 공급자 OSV JSON의 절대 경로와 SHA-256을 등록한다. 이 경로는 정확한 영향 버전 목록과 수정 버전이 필요하다. 예제는 고정한 합성 문서 한 개만 사용한다. 해시 일치는 공급자의 신원을 인증하지 않는다.

기존 KEV 수집기가 최근 24시간 안에 수집한 등재 정보, 외부 노출, 확인된 미탐과 악성 패키지 표식을 우선순위에 반영한다. 악성 패키지 신호는 일반 업데이트를 보류하고 별도 사고 대응 대상으로 남긴다. 조회 실패, 수정 정보 부재, 권고에 없는 버전, 현재도 영향받는 후보는 배포하지 않는다.

### 소스와 기존 도구 판정

`project`는 선택 사항이다. 같은 프로젝트에 대해 이미 수행한 `survey`의 등록 파일과 줄 번호·CWE·심각도, 명세에 기록된 버전을 연결한다. 파일 번호는 `files` 순서로 1부터 시작한다. 이 명령은 소스를 외부 모델에 전송하지 않는다. 파일 연결은 조사 단서이며 해당 코드가 공격받았다는 증거는 아니다.

`detections`는 [gaps 입력 폴더](gaps.ko.md)와 운영자가 보관하는 연결표를 사용한다. `links`는 `[{"scope":"SCOPE_HEX","service":"orders","version":"1.0.0","advisory":"CVE-2099-90001","id":"EVENT_HEX"}]` 형식이다. 조직·서비스·운영 버전·권고·사건 번호가 연결된 활동만 집계한다. 하나의 사건은 한 번 센다. 별도 판정이 있는 위험 중 적용 가능한 모든 도구가 통과시킨 것만 미탐이다. 연결표가 없으면 미확인으로 남기며 근거가 있는 미탐 0건과 구분한다.

### 배포물, 호환성과 독립 시험

CI가 승인된 빌드를 발행하면 `release_file`을 원자적으로 교체한다. 파일 형식은 `{"service":"orders","candidate":{"version":"1.0.1","file":"/srv/wheels/examplepkg-1.0.1-py3-none-any.whl","sha256":"CANDIDATE_SHA256"}}`이다. 또는 `response.candidate`에 같은 후보 객체를 직접 넣는다. 두 방식 중 하나만 사용한다. 후보가 없으면 영향 정보와 `awaiting_artifact`를 남긴다. 인터넷에서 임의의 패키지를 내려받지 않는다.

기본 정책은 숫자 2~4개로 구성된 안정 버전의 상향 변경이다. 주 버전 변경에는 `allow_major=true`가 필요하다. 내장 Python 경로는 새 가상 환경에 현재 휠과 고정한 의존 휠을 설치하고 후보 설치 가능 여부를 검사한다. 후보로 업그레이드한 뒤 메타데이터와 [pip check](https://pip.pypa.io/en/stable/cli/pip_check/)를 확인하고 독립된 Python 테스트를 실행한다. 의존성 자동 다운로드는 사용하지 않는다. 테스트는 실패 시 0이 아닌 종료 코드를 반환한다.

Python 가상 환경은 패키지를 분리한다. 호스트 파일이나 네트워크 접근까지 막는 보안 경계는 제공하지 않는다. 신뢰한 빌드와 검사 코드만 사용하고 운영 권한이 없는 별도 실행 계정에서 시험한다. 조직의 격리 CI·VM 또는 다른 생태계는 `response.driver`에 검토한 Python 어댑터 경로와 해시를 등록한다. 어댑터는 임시 폴더에서 `compatibility`, `isolated_upgrade`, `dependency_check` 순서로 실행된다. 같은 격리 환경을 준비·갱신·검사하고 마지막에 `installed.json`에 `case`, `version`, `sha256`을 기록한다. 호출자는 어댑터가 격리를 실제로 제공하는지 보증해야 한다. 별도 `test`가 다시 확인한다.

배포물, 기준 파일, 의존 휠, 테스트, 드라이버와 `hooks`는 각각 절대 경로와 소문자 SHA-256 지문을 쓴다. 제어 파일, CI 배포 목록, 실행 파일과 런타임 확인 파일은 외부 입력과 별도 권한으로 보관한다. 신규 배포가 필요한 경우 신뢰하는 운영자가 독립 시험과 복구 절차를 사전 등록해야 한다.

### 배포와 복구

준비 단계와 별개로 기존 [관리자 승인](channels.md)을 받는다. 승인 요청에 표시되는 명령 인자에는 비밀을 넣지 않는다. 실행 직전 권고·운영 버전·사건 근거·등록 설정·승인 기한·배포 파일과 시험 지문을 재확인한다. 승인 한 건은 한 번만 실행한다.

배포 및 복구 명령은 표준입력에서 `case`, `service`, `package`, `version`, `target`, `artifact`, `sha256`을 담은 JSON을 읽는다. `artifact`는 검증한 파일을 새로 복사한 임시 경로다. 배포 도구는 해당 파일을 사용하고 영구 백업을 따로 보관한다. 운영 수집기는 설치가 실제로 바뀔 때 버전·지문·시각을 갱신한다. 검증 명령은 서비스 가용성과 실제 업무를 점검한다.

등록한 배포 또는 배포 직후의 반복 검사에 실패하면 `rollback`을 실행한다. `verify_recovery` 성공, 기존 버전과 파일 지문까지 확인돼야 복구 성공이다. 기본 관찰은 5초 간격 3회이며 1~20회와 0~60초로 설정할 수 있다. 이 창 이후의 장애 감시와 배포 중 프로세스가 종료된 경우의 수동 조사는 운영자가 맡는다. `deployment_uncertain`은 자동으로 재실행하지 않는다.

## 참고한 오픈소스

- [Dependency-Track의 근거 대조](https://github.com/DependencyTrack/dependency-track/blob/9e8b53f31865c8c81af08f87ae134580229cce2b/apiserver/src/main/java/org/dependencytrack/vulnanalysis/ReconcileVulnAnalysisResultsActivity.java#L448-L467)에서 수집 실패 시 이전 근거를 유지하는 원칙을 참고했다.
- [Renovate의 수정 버전 필터](https://github.com/renovatebot/renovate/blob/55504c791e4ec4681c8e0f9a24469697ebea549d/lib/workers/repository/process/lookup/vulnerability.ts#L52-L91)를 참고해 권고에 제시된 버전과 현장 배포물을 대조했다.
- [Argo Rollouts의 배포 전후 검사](https://github.com/argoproj/argo-rollouts/blob/0c1c2cd923e07bb3b64cd8f3c0d61d8a66198d32/rollout/analysis.go#L106-L169)에서 검사 실패와 불확실한 결과를 구분하는 방식을 참고했다.

참고 프로젝트의 코드를 제품에 포함하지 않았다. 실제 설치 방식과 승인·복구 처리는 기존 DI 기능을 확장했다.

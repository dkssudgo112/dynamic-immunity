# 가상 패치로 정식 업데이트 전까지 보호하기

[권고 자동 감시](watch.ko.md)로 신규 권고를 수집하고 독립 검증 후 두 종류의 승인 요청을 준비할 수 있다.

[English](virtual-patching.md) · [CLI](cli.ko.md#virtual) · [정식 업데이트](response.ko.md) · [코드 검토 연결](adapt.ko.md) · [AI 권한](ai-gateway.ko.md)

가상 패치는 취약한 버전이 실행되는 동안 검증한 조건에 맞는 요청이나 작업을 일시 제한한다. 적용 범위는 실제로 연결한 검사 지점과 관찰 가능한 필드까지다. 정식 수정을 계속 진행하고 가상 패치의 적용 여부와 업데이트 결과를 각각 확인한다.

**기존 설치에서 바뀌는 동작**  `feed`의 CVE 초안은 관찰 전용이다. 기존에 자동 활성화된 CVE 규칙도 새 엔진에서는 관찰로만 읽는다. 일반 학습 주기나 두 번째 모델의 검토만으로 차단으로 전환되지 않는다. 전환 전에 기존 보호 목록을 검토하고 필요한 계획을 별도로 준비한다. 가상 패치 권한을 다른 서버로 복제하지 않는다. 이미 실행 중인 이전 프로세스에는 새 동작이 반영되지 않는다.

## 먼저 격리 예제 실행하기

현재 저장소를 설치한 가상 환경에서 실행한다.

```sh
python -m pip install .
immunity demo cve
```

임시 홈에서 모의 권고와 작성자, 모의 관리자, 상태 관찰을 사용한다. 로컬 프록시에서 승인 전 200, 시범 적용과 상태 검사 후 제한 요청 403, 정상 요청 200을 확인한다. 예제 패키지를 별도로 검증·승인해 배포한 뒤 `FIXED`까지 확인한다.

아래는 소스가 없는 데이터베이스 서비스 예제다. 명령의 환경 변수는 이 실습에서만 사용한다. 실서비스 키는 별도 보안 저장소에서 공급한다.

```sh
export DI_VIRTUAL_HEALTH="$(python -c 'import secrets; print(secrets.token_hex(32))')"
immunity virtual demo db-lab --mode runtime --target database.read
immunity --home db-lab virtual prepare export --news db-lab/news.txt
immunity --home db-lab virtual status export
immunity --home db-lab approvals show ID
immunity --home db-lab approvals approve ID --by lab-admin
immunity --home db-lab virtual status export
```

`ID`는 이번 가상 패치의 `approval`로 교체한다. 승인 후 상태는 `pilot`이다. 예제의 관찰 파일을 공급하지 않으면 300초 뒤 제한이 끝난다. `immunity --home db-lab virtual withdraw export`로 먼저 철회할 수 있다. 소스 보유 예제는 새 경로에서 `immunity virtual demo code-lab --mode source --target web.request`를 쓴다. 생성된 코드 리뷰와 판정은 합성 자료다.

## 서비스와 근거 연결

한 DI 홈을 한 서비스에 전용으로 연결한다. 요청자가 보낸 Host 헤더로 서비스를 결정하지 않는다. 기존 [업데이트 계획](response.ko.md)의 이름을 `update`에 지정한다. 보호 준비에는 배포물이 없어도 된다. 운영 버전·파일 지문·노출 여부가 확인돼야 하며 OSV 또는 지문을 고정한 발행자 기록에서 권고가 해당 버전과 일치해야 한다. 악성 패키지 판정은 별도 사고 대응으로 넘긴다. 뉴스는 권고 ID를 고르는 필터로만 사용한다.

```json
{
  "virtual_service": "orders",
  "virtual_patches": {
    "export": {
      "update": "orders",
      "advisory": "CVE-2099-90001",
      "mode": "runtime",
      "target": "database.read",
      "author": "local",
      "automatic": false,
      "training": {"file": "<absolute-training-path>", "sha256": "<sha256>"},
      "validation": {"file": "<absolute-validation-path>", "sha256": "<sha256>"},
      "health": "<absolute-health-path>",
      "health_env": "DI_VIRTUAL_HEALTH",
      "pilot_percent": 20,
      "soak_seconds": 60,
      "ttl_seconds": 3600
    }
  }
}
```

- **소스 미보유**  `runtime`은 `source` 속성을 거부한다. 가상 패치 준비 과정에서 프로젝트 폴더와 기존 코드 검토를 열지 않는다. 정식 업데이트에도 소스가 없으면 업데이트 계획의 `project`를 생략한다.
- **소스 보유**  `source` 모드에서는 [기존 Claude 또는 자체 검토를 고정한](adapt.ko.md) `source` 속성을 추가한다. 예를 들어 `immunity --home HOME adapt pin --root PROJECT --map database.sensitive=reports.py --claude review.json`의 출력이다. 같은 영역에 연결된 채택 항목이 있어야 한다. 관리자가 해당 버전과 보호 대상의 대응 관계를 검토한다. 자료가 사라져도 무소스 모드로 전환하지 않는다.
- **제안 방식**  `local`은 학습 사례를 구별하는 결정적 조건을 구성한다. `ai`는 허가된 연구 모델이 집계와 필드 이름, 최근 피드백을 바탕으로 검증 가능한 후보 중 하나를 선택한다. 원문·인물·경로·검증 표본은 모델 입력에서 제외한다. `feed`는 같은 권고·패키지·버전에서 만들어진 관찰 초안 중 허용한 필드의 정확 일치 조건만 사용한다. 이 경로는 웹과 에이전트에 한정되며 권고 모델에 별도 권한이 필요하다. 가상 패치 계획이 있는 홈은 일반 권고 초안에 저장된 프로젝트 프로필을 보내지 않는다.
- **기억**  계획별로 종료한 최근 32건의 규칙 지문과 결과를 남긴다. 오탐·장애·독립 평가 실패가 있었던 조건과 그보다 넓은 조건을 후보에서 제외한다. 거절한 동일 요청을 자동으로 반복하지 않는다. 수정한 근거를 다시 고정해 별도로 심사한다.

### 독립 판정 파일

아래 파일과 같은 구조로 학습과 검증을 각각 준비한다. `runtime_sha256`은 해당 실행 파일의 실제 지문이다. 사례·주체 별칭은 파일 안과 두 파일 사이에서 각각 겹치지 않아야 한다. 파일마다 보호 대상과 정상 사례가 각각 2개 이상 필요하다. 같은 경로나 자원에 대한 정상 업무도 최소 1개가 있어야 한다. 운영자가 제공한 정상 예시와 신뢰된 기존 정상 표본도 웹·에이전트에서 확인한다.

```json
{
  "binding": {"service":"orders","advisory":"CVE-2099-90001","target":"database.read","version":"1.0.0","runtime_sha256":"<sha256>"},
  "cases": [
    {"id":"a1","subject":"s1","expect":"protect","fields":{"resource":"orders","qualifier":"private_notes"}},
    {"id":"a2","subject":"s2","expect":"protect","fields":{"resource":"orders","qualifier":"private_notes"}},
    {"id":"a3","subject":"s3","expect":"allow","fields":{"resource":"orders","qualifier":"title"}},
    {"id":"a4","subject":"s4","expect":"allow","fields":{"resource":"other","qualifier":"private_notes"}}
  ]
}
```

판정 파일은 최대 512건·1 MiB다. 공개 가능한 비교용 값만 넣고 비밀과 실명은 제외한다. 선택된 필드의 값을 대소문자 구분 없이 모두 비교한다. 독립 검증자가 실제 서비스의 정상 업무와 보호해야 할 조건을 별도로 선정하고 파일 쓰기 권한을 분리해야 한다. 지문만으로 판정의 정확성이나 작성자의 독립성을 입증할 수 없다.

| 대상 | 사례 필드 | 적용 지점 |
|---|---|---|
| `web.request` | `path_clean`, `args`의 단일 이름=값, `method` | Python 프록시·인증 엔진. 경로와 인자 필수 |
| `agent.tool` | `tool`, `source`, `labels`의 분류 하나 | DI 도구 호출 검사. 도구와 한 가지 이상 추가 조건 |
| `mcp.call` | `mcp_server`, `mcp_tool`, `source` | MCP 프록시. 서버와 도구 필수 |
| `database.read` 등 | `resource`, `qualifier` | SQLite는 표와 열, 삽입·삭제 시 insert·delete |
| `host.execute`, `network.egress`, `iam.grant`, `cloud.write`, `jenkins.deploy` 등 | `resource`, `qualifier` | 등록한 작업 직전의 신뢰된 애플리케이션 연동 |

웹 가상 패치가 있는 홈은 자동 선택 시 Python 엔진을 사용한다. 독립 Rust Edge 실행을 명시하면 거부하고, 전달형 Edge는 엔진에 판정을 위임한다. 기존 서버를 다시 시작하고 실제 요청 경로가 이 엔진을 통과하는지 확인한다.

SQLite는 `from dynamic_immunity.control.gates import virtual_database` 후 `virtual_database(engine, path, actor)`로 연결한다. 기존 중앙 정책이 있는 현장에서는 `guarded_database(site, path, actor, virtual_engine=engine)`으로 양쪽 검사를 유지한다. 새 연결에 적용하고 실제 사용 중인 연결 풀을 확인한다.

기타 [작업 종류](../src/dynamic_immunity/control/model.py)는 실행 직전에 `immunity --home HOME virtual check network.egress`의 표준 입력으로 `{"actor":"account-alias","resource":"registered-service","qualifier":"restricted-destination"}`처럼 전달한다. 서버가 인증한 주체와 실제 작업에서 얻은 값을 사용한다. 종료 코드 1은 거부, 2는 오류다. 0이어도 원래 접근 검사를 계속한다. Python 연동은 `dynamic_immunity.ops.virtual_patch.check_operation`을 사용한다. 이 기능은 연결하지 않은 OS나 네트워크 장비를 원격으로 변경하지 않는다. 불변 백업과 별도 복구 권한은 대상에서 제외한다.

## 서로 다른 위험을 함께 보호하기

예를 들어 같은 주문 테이블에서 `private_notes`와 `archive_notes` 두 열의 읽기를 제한하고 `title`은 허용해야 할 수 있다. 이전에는 한 조건으로 두 제한을 모두 표현할 수 없었다. 이제 한 서비스·버전·권고·작업 안에서 조건을 자동으로 묶는다. 일반 설정은 그대로 둔다.

1. 한 조건이 학습 사례를 모두 구분하면 기존 방식과 승인 형식을 유지한다. 어려우면 학습 자료에 실제로 함께 나타난 필드 조합에서 최대 8개 조건을 고른다. 한 조건 안의 값은 모두 일치해야 한다. 묶음에서는 한 조건이 맞으면 해당한다. 서로 다른 행의 값을 섞지 않는다.
2. 학습에서 이미 배정한 사건은 다른 조건의 근거로 재사용하지 않는다. 각 조건이 단독으로 보호하는 주체가 학습과 독립 검사에서 각각 2명 이상이어야 한다. 두 자료에 모두 해당 자원의 정상 사례가 있어야 한다. 일부 위험이 빠지거나 정상 사례 하나라도 막으면 승인할 수 없다. 탐색을 제한하므로 가능한 조합을 모두 찾는다는 보장은 없다.
3. `ai`는 허가된 연구 경로가 필요하다. `auto`는 해당 경로를 쓸 수 없으면 로컬 선택을 허용한다. 호출 후 형식 위반이나 후보 검증 실패를 승인으로 처리하지 않는다. 이전 `feed` 초안은 단일 조건만 지원한다. 선택 과정의 범위는 [연구 근거](research-evidence.ko.md)에 정리했다.
4. `virtual status NAME`의 `record.proposal.selector.any`와 `record.checks.validation.groups`는 같은 순서다. `unique`는 그 조건만 보호한 사례 수다. 한 번의 승인이 전체 묶음에 적용되고 한 조건이라도 오탐이 확인되면 함께 회수한다. 어느 조건이 원인인지 확정할 수 없으므로 기존 실패 이력은 구성 조건 각각과 그보다 넓은 조건을 함께 제외한다.

앞의 실습에서 새 디렉터리를 쓰고 `virtual demo`에 `--grouped`를 붙이면 두 열을 확인할 수 있다. 실습은 구분 가능한 합성 예제이며 정상 사례 2건으로 운영 오차단율을 추정할 수 없다.

## 긴급 처리와 관리자 결정

| 확인한 상황 | 승인 요청 전 최소 관찰 | 요청 준비 목표 |
|---|---:|---:|
| 외부 노출과 함께 해당 권고의 최신 KEV 등재 또는 미탐을 확인 | 추가 대기 없음 | 15분 이내 |
| 그 밖의 외부 노출, KEV 등재 또는 미탐 | 30분 | 1시간 이내 |
| 내부 노출 | 1시간 | 6시간 이내 |
| 격리된 자산 | 24시간 | 24시간 |

목표는 `started`부터 `due`까지의 내부 처리 기준이다. 실제 달성 시간은 입력 준비와 작업자 실행에 따라 달라진다. `automatic`을 켜면 Defender가 기본 60초마다 준비한다. 꺼도 등록된 계획의 상태 관찰은 유지한다. `immunity --home HOME defender run`을 실행하거나 `virtual monitor NAME`을 주기적으로 호출한다. 관찰 중에는 일치 건수만 집계한다.

`virtual status NAME`으로 실제 조건과 검증 결과를 확인한다. `approvals show ID` 또는 기존 승인 채널에서 담당자가 결정한다. 작업자는 저장된 승인·기한·서비스·실행 파일·코드 검토·두 판정 파일을 재확인한다. 승인에는 1~25%의 고정된 주체 집단에 대한 시범 적용과 정상 시 전체 확대가 포함된다. 관찰 전용 엔진은 차단하지 않는다.

## 상태 검사와 회수

독립 상태 수집기와 검증 작업자에 전용 비밀 키를 공급한다. 최소 32바이트이며 모델이나 외부 알림 채널과 공유하지 않는다. 다음 구조에 실제 승인 번호, 승인 근거 지문 `proof`, 조사 시각의 유닉스 초와 실측 결과를 넣는다.

```json
{"approval":"<approval>","proof":"<proof>","observed":1700000000,"healthy":true,"false_positives":0,"samples":12}
```

수집기는 `immunity virtual attest DI_VIRTUAL_HEALTH < report.json`의 성공한 출력으로 해당 계획의 `health` 파일을 원자적으로 교체한다. 승인 후 300초 안에 최초 보고가 필요하다. 지정된 시범 기간을 사이에 두고 서로 다른 시각에 표본이 있는 정상 보고가 2번 이상 도착해야 확대한다. 계속 300초 이내의 새 보고를 공급한다. 이전 승인 자료나 같은 보고를 다시 읽어도 수명이 연장되지 않는다.

- 장애나 오탐이 확인되면 해당 가상 패치만 철회한다. 보고가 만료되거나 승인 유효 기간이 끝나면 다음 요청부터 제한 권한이 사라진다. 최대 수명은 승인 시각 기준 600~604800초로 설정하며 관찰 주기와 무관하다.
- `virtual withdraw NAME --false-positive`로 오탐을 확정할 수 있다. 일반 철회에는 마지막 옵션을 생략한다. `status`에서 `enforcing`, `hits`, `history`를 확인한다.
- [정식 업데이트](response.ko.md)는 `respond prepare NAME`으로 별도 검증과 승인을 받는다. 같은 사건의 승인된 배포와 검증이 성공하고, 실행 버전과 파일 지문까지 일치하면 `fixed`로 회수한다. 업데이트 검증 중에는 새 실행 파일에 기존 승인을 적용하거나 승인 기간을 연장하지 않는다. 업데이트 실패 후 원래 버전으로 복구되면 유효한 가상 패치를 유지한다. 운영 근거가 바뀌거나 확인할 수 없으면 `stale`로 보류하고 조사한다. 이 상태는 취약점 해소를 뜻하지 않는다.

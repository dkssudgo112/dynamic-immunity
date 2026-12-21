# 새 보안 권고를 자동으로 확인하기

[English](watch.md) · [명령](cli.ko.md#watch) · [가상 패치](virtual-patching.ko.md) · [정식 업데이트](response.ko.md) · [AI 연결](ai-gateway.ko.md)

`immunity watch`는 새 권고 ID를 수집하고 등록한 서비스의 실행 버전을 확인한다. 설정한 작업자가 계속 실행되는 동안 기본 5분마다 확인한다. 설치만으로 외부 통신이나 운영 변경을 시작하지 않는다.

## 먼저 승인 직전까지 시험하기

저장소에서 설치한 CLI와 새 디렉터리를 사용한다. 아래 두 일회용 키와 합성 자료는 실습 전용이다. 같은 셸에서 실행한다.

```sh
export DI_VIRTUAL_HEALTH="$(openssl rand -hex 32)"
export DI_WATCH_WITNESS="$(openssl rand -hex 32)"
immunity watch demo watch-lab --mode runtime --target database.read --grouped
immunity --home watch-lab watch run
immunity --home watch-lab watch status
immunity --home watch-lab approvals
```

이 예제의 `--grouped`는 같은 테이블의 두 열을 보호하고 일반 열은 열어 둔다. `immunity --home watch-lab virtual status export`에서 각 조건을 단독으로 뒷받침하는 주체 수와 승인 상태를 확인한다. 이미 초기화한 운영 홈에서 [`protect`](cli.ko.md#protect)가 실행 중이면 별도 작업자를 더 띄울 필요가 없다.

가상 패치와 정식 업데이트가 서로 다른 승인 번호로 대기한다. 같은 입력으로 다시 실행해도 새 심사를 발행하지 않는다. 소스가 있는 경우 새 실습 디렉터리에 `--mode source --target agent.tool`을 사용한다. 두 예제 모두 로컬 합성 권고와 배포물을 사용한다. 새 홈에서 외부 AI나 메신저를 사용하지 않는다.

## 운영자가 한 번 연결할 항목

1. [서비스별 업데이트 계획](response.ko.md)에 실행 파일 관측, 패키지, 노출 상태, 검증·복원 절차를 등록한다. `response.automatic`은 대조만 하면 `scan`, 격리 시험과 승인 요청까지 하면 `prepare`로 정한다. 기본 `off`는 제외한다. `release_file`을 쓰면 배포물이 나중에 도착해도 다음 주기에 확인한다.
2. 개인 홈의 `config.json`에 아래처럼 수집처를 등록한다. 원하는 출처만 선택한다. 아래 URL은 일부 목록을 읽는 예다. 모든 발표를 수집하거나 각 서비스의 즉시 반영을 보장하지 않는다.

```json
{
  "advisory_watch": {
    "sources": {
      "github": {"url": "https://api.github.com/advisories?per_page=30"},
      "debian": {"url": "https://www.debian.org/security/dsa-long"},
      "cisa": {"url": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"},
      "vendor": {"file": "/srv/site/bulletins.txt"}
    }
  }
}
```

3. 각 `updates.NAME.response`에 `"witness": {"file": "/srv/site/independent.json", "key_env": "DI_WATCH_WITNESS"}`를 추가한다. 새 모드는 홈 전체에 적용된다. 독립 근거가 없는 기존 응답 계획의 승인 준비와 일반 피드의 직접 업데이트 요청은 보류된다. 기존 `feed` 초안 생성도 중지한다. 전환 전에 모든 계획을 검토한다.
4. [가상 패치 계획](virtual-patching.ko.md)의 서비스, 작업 종류, 모드, 상태 점검, 시험 적용 비율과 만료 시간을 유지한다. 아래 필드를 바꾸면 권고마다 설정을 편집할 필요가 없다. 한 계획은 한 번에 한 건을 맡는다. 동시 대응이 필요하면 별도 이름으로 등록한다.

```json
{
  "advisory": "auto",
  "automatic": true,
  "author": "auto",
  "training": {"file": "/srv/site/train.json"},
  "validation": {"file": "/srv/site/check.json"}
}
```

5. `immunity --home SITE watch run`으로 확인한 뒤 기존 Defender 작업자를 해당 설정으로 실행한다. 별도 작업자가 필요한 경우 `immunity --home SITE defender run`을 사용한다. `defender.timers.advisory-watch`는 초 단위다. `0`이면 정기 수집을 중지한다. 기존 임시 보호의 상태 점검은 별도로 유지한다. `watch status`는 마지막 수집 시점과 경과 시간을 보여준다. 현시점의 승인·적용 결과는 `virtual status NAME`과 `respond status NAME`에서 확인한다.

## 뉴스와 제조사 서버를 신뢰하지 않는 방법

RSS, Atom, JSON, 텍스트에서 CVE, GHSA, PYSEC, MAL 식별자만 추출한다. 원문, 기사 속 링크, 설치 명령, XML 외부 엔티티를 실행하거나 AI에 보내지 않는다. 최대 12개 출처에서 각각 UTF-8 4 MiB, 고유 식별자 8,192개까지 처리한다. 공개 HTTPS의 기본 포트에서 인증서를 확인하고 처음 확인한 공개 IP로만 연결한다. 리디렉션과 압축 응답을 거절한다. 인증이 필요한 API는 별도 수집기가 일반 파일을 원자적으로 교체하는 방식으로 연결한다. 키를 URL에 넣지 않는다.

`inventory`는 기존 인벤토리 작업자가 확인한 최근 SBOM·설치 자산의 참고 일치다. 배포 판단은 등록한 서비스의 15분 이내 관측과 OSV 또는 고정된 발행자 기록을 다시 대조한다. OSV 사용 시 등록한 패키지 이름·생태계·버전을 외부에 질의한다. 외부 전송을 막으려면 `feeds.osv_enabled=false`로 두고 검토한 `response.record`를 사용한다. 뉴스에 없더라도 알려진 취약점을 검사한다. 뉴스에 등장한 것만으로는 시험 설치, AI 제안, 승인 요청을 시작할 수 없다.

독립된 검증 시스템이 영향 버전과 수정 버전, 배포물 지문, 두 시험 자료를 자체 확인한 후 아래 형식의 판정 파일을 발행한다. 같은 제조사 자료를 복제한 미러 두 곳은 독립 근거가 되지 않는다. 수집 결과를 그대로 서명하는 자동화는 금지한다. 다음 예시는 형식 설명용이며 지문과 시각은 실제 검증값으로 교체한다.

```json
{
  "update": "orders", "service": "orders", "ecosystem": "PyPI", "package": "di-example",
  "version": "1.0.0", "runtime_sha256": "RUNTIME_SHA256",
  "serial": 42, "issued": 1900000000, "expires": 1900003600,
  "advisories": [{"id": "CVE-2099-90001", "fixed": ["1.0.1"]}],
  "release": {"version": "1.0.1", "sha256": "ARTIFACT_SHA256"},
  "protections": {}
}
```

```sh
immunity watch attest DI_WATCH_WITNESS --panel export train.json check.json < reviewed.json > independent.new
```

성공한 경우에만 검증 시스템이 결과를 작업자의 지정 경로에 원자적으로 게시한다. `--panel`은 반복할 수 있다. [서로 다른 주체의 학습·검증 사례](virtual-patching.ko.md)를 준비해야 한다. 검증기는 두 파일의 서비스·버전·지문·권고·작업 연결을 확인하고 해시를 계산한다. 작업자는 독립 정답을 모델에 제공하지 않는다. 근거가 없으면 자동으로 정답을 만들지 않는다. `release`가 `null`이어도 해당 작업의 가상 패치는 별도 심사할 수 있다.

- 판정은 HMAC-SHA256으로 인증한다. 검증기와 작업자만 서로 공유하는 무작위 키를 사용하고 상태 점검, 모델, 제조사 계정과 분리한다. 작업자도 인증 코드를 생성할 수 있다. 이 장치가 검증자의 실제 독립성이나 두 시스템이 함께 탈취된 상황까지 보장하지는 않는다.
- `issued`와 `expires`는 유닉스 초이며 유효기간은 최대 24시간이다. 계획별 `serial`은 내용이 바뀔 때마다 증가시킨다. 마지막 번호는 홈의 DB에 보존한다. 같은 내용 재조회는 허용하고 낮은 번호, 같은 번호의 다른 내용, 만료를 거절한다. 판정을 갱신하지 않으면 자동 연결된 임시 제한도 효력을 잃는다. 새 번호에 빈 `advisories`와 `protections`, `release: null`을 발행해 철회할 수 있다.
- 발행자의 각 기록에는 검증자가 확인한 ID 또는 별칭 하나와 정확히 같은 수정 버전 목록이 필요하다. `fixed`는 중복 없이 정렬한다. 검증되지 않은 별칭은 승인 근거에 추가하지 않는다. `witness_*`는 확인 불가 또는 불일치, `release_conflict`는 배포물 불일치다. `unavailable`과 `no_identifiers`를 구분한다. 출처 장애가 취약점 해소를 뜻하지 않는다.

## AI와 최종 결정

`local`은 로컬 규칙을 고른다. `ai`는 허가된 모델이 필요하다. `auto`는 선택 가능한 연구 경로가 없으면 로컬 규칙을 고른다. [AI 게이트웨이](ai-gateway.ko.md)의 `research` 경로에서 사용 가능한 프로필을 순서대로 최대 3개까지 시도한다. 호출마다 기존 예산을 적용한다. 모델이 거부하면 다음 모델로 넘기지 않는다. 실패한 동일 근거로 정기 호출을 반복하지 않는다.

OpenAI 호환, Responses, Messages, Gemini, Ollama와 기존 CLI 프로필을 같은 방법으로 연결한다. 자체 API나 AI 도구는 별도 어댑터에서 지원 프로토콜로 변환한다. 예를 들어 `custom` 프로필의 `POST /chat/completions` 응답은 `{"choices":[{"message":{"content":"{\"choice\":0}"}}]}` 형식이다. 임의의 도구 실행 권한을 부여하지 않는다. 모델은 미리 검토 가능한 조건의 필드명과 집계만 보고 선택 번호 하나만 돌려준다.

가상 패치에는 정상 업무 보존과 독립 검증, 관리자 승인, 제한된 시범 적용과 상태 점검이 필요하다. 정식 업데이트에는 별도 격리 시험과 별도 승인이 필요하다. 두 경로 모두 실행 전에 근거를 다시 확인한다. 감시 모드의 배포 명령은 작업자의 비밀 환경 변수를 상속하지 않는다. 사이트 전용 실행 계정과 격리된 시험 환경을 사용한다. 가상 환경만으로 신뢰할 수 없는 프로그램 실행을 격리할 수 없다.

[OWASP의 간접 프롬프트 인젝션 설명](https://cheatsheetseries.owasp.org/cheatsheets/LLM_Prompt_Injection_Prevention_Cheat_Sheet.html)과 [TUF의 만료·이전 버전 검증](https://theupdateframework.github.io/specification/latest/)을 참고했다. 이 기능은 전체 TUF 클라이언트를 구현하지 않는다.

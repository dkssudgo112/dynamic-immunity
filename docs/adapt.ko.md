# 코드 리뷰와 운영 미탐으로 보완 경보 개선하기

[장기 침투 징후와 현장 보호](persistence.ko.md)에서 30~365일 관찰과 현재 상태 대조를 설정할 수 있다.

[English](adapt.md) · [명령어](cli.ko.md#adapt) · [운영 기록 형식](gaps.ko.md) · [AI 권한과 예산](ai-gateway.ko.md)

`immunity adapt`는 서비스별로 한 가지 시간 순서 규칙을 관리한다. 예를 들어 같은 계정에서 인증 위험 신호와 프로세스 실행이 차례로 관찰된 뒤 대량 조회가 발생할 때 기존 도구들이 모두 통과시킨 건을 살펴본다. 독립 검증 뒤 관리자가 승인하면 새 일치 건을 담당자에게 알린다. 이 명령에는 트래픽 차단, 코드 실행, 패치 배포 권한이 없다.

| 현장 | 사용하는 근거 | 자료가 없거나 바뀌면 |
|---|---|---|
| 소스 보유 `source` | 지정 버전의 Claude 보안 리뷰 또는 기존 DI 자체 검토에서 찾은 파일과 운영 신호의 매핑, 운영 판정 | 해당 보완 경보 중지. 자동으로 모드를 바꾸지 않는다. |
| 소스 미보유 `runtime` | 허용한 운영 신호, 기존 제품별 결정, 별도 사후 판정 | 소스 경로와 리뷰 설정을 거부한다. 미확인 판정을 미탐으로 세지 않는다. |

## 별도 홈에서 두 번의 승인을 연습하기

현재 저장소에서 `python -m pip install .`로 설치한다. 다음 예제는 합성 데이터, 로컬 규칙 제안, 비어 있는 외부 알림 설정을 쓴다. 소스 예제의 리뷰도 합성이다. 새 경로에서 각각 실행한다.

```sh
immunity adapt demo demo-runtime --mode runtime
immunity adapt demo demo-source --mode source
immunity --home demo-runtime adapt learn reports
immunity --home demo-runtime adapt scan reports
immunity --home demo-runtime approvals show ID
immunity --home demo-runtime approvals approve ID --by demo-admin
immunity --home demo-runtime adapt scan reports
immunity --home demo-runtime adapt status reports
```

`ID`는 방금 나온 `approval` 값이다. 승인 전 경보는 0건, 첫 승인 후 3건이다. 같은 홈에서 `learn`부터 새 ID로 반복하면 이전 3건의 중복 없이 2건이 더 나온다. 기존 탐지 2건과 판정 누락 1건은 별도로 표시된다. `demo-source`로 홈을 바꾸면 같은 절차에서 파일 연결도 확인할 수 있다. 데모의 사후 판정과 미판정 경보는 서로 다른 기간의 사건이다.

## 소스가 없는 현장

개인 DI 홈의 `config.json`에 서비스별로 `defense_reviews`를 추가한다. 아래 예시의 경로와 범위는 실제 값으로 교체한다. `scope`는 해당 서비스의 `train/stack.json`에 있는 64자리 소문자 16진수 값이다. 이벤트 별칭과 제품 목록은 한 서비스 안에서 일관되게 유지한다.

```json
{
  "defense_reviews": {
    "reports": {
      "mode": "runtime",
      "scope": "<scope>",
      "directory": "<absolute-ledger-directory>",
      "targets": ["database.bulk"],
      "author": "local",
      "automatic": false
    }
  }
}
```

`targets`는 [등록된 신호](../src/dynamic_immunity/control/model.py) 중 보완 경보를 낼 대상이다. 인증, 호스트, 클라우드, 네트워크, 백업 등 여러 영역의 선행 신호를 함께 쓸 수 있다. 한 계획은 한 규칙을 승인한다. 동시에 여러 규칙이 필요하면 계획 이름을 분리한다.

## 소스가 있는 현장

관리자가 검토한 버전과 보고서의 출처를 먼저 확인한다. [Anthropic 공식 Action](https://github.com/anthropics/claude-code-security-review)의 [results-file](https://github.com/anthropics/claude-code-security-review/blob/0c6a49f1fa56a1d472575da86a94dbc1edb78eda/action.yml#L56) 또는 같은 형식으로 정리한 기존 Claude Code 보안 리뷰를 사용한다. `/security-review`의 자유 형식 답변은 자동 해석하지 않는다. 이미 완료한 검토에서 담당자가 확인한 항목만 아래처럼 내보낼 수 있다.

```json
{
  "analysis_summary": {"review_completed": true},
  "findings": [{"file": "reports.py", "line": 42, "severity": "HIGH"}]
}
```

두 명령 중 근거에 맞는 하나를 고른다. `--survey`는 같은 홈과 프로젝트에서 이미 수행한 `immunity survey`의 마지막 결과를 읽는다. 기존 검토를 새로 실행하거나 소스를 전송하지 않는다.

```sh
immunity --home HOME adapt pin --root PROJECT --map database.bulk=reports.py --claude claudecode-results.json
immunity --home HOME adapt pin --root PROJECT --map database.bulk=reports.py --survey
```

출력은 경로를 포함한 비공개 설정 조각이다. 앞의 계획에서 `mode`를 `source`로 바꾸고 `targets`를 삭제한 자리에 출력의 `source` 속성을 넣는다. 여러 파일은 `--map`을 반복한다. 입력 보고서가 참조하는 경로는 직접 열지 않는다. 관리자가 지정한 파일에 실제 채택 항목이 있어야 해당 대상 신호가 학습에 들어간다. 제외된 결과, 설명, 수정 제안은 무시한다.

DI는 등록 시점의 파일과 검토 결과를 해시로 고정한다. 원 보고서가 해당 커밋에서 생성됐는지는 등록자가 CI 이력이나 검토 기록으로 확인해야 한다. 새 버전은 새로 검토하고 다시 고정한 뒤 새 계획으로 승인받는다. 경로, 별칭, 원문, 홈, 승인 자료는 공개 저장소에 올리지 않는다.

## 피드백과 독립 검증

`directory` 아래 각 폴더는 [동일한 네 파일](gaps.ko.md)로 구성한다. `stack.json`, `events.jsonl`, `decisions.jsonl`, `reviews.jsonl`이다. 수집 측에서 완성한 폴더를 원자적으로 게시하고, 검증 자료와 사후 판정은 제안 모델이 쓰지 못하게 분리한다.

| 순서 | 폴더 | 역할 |
|---|---|---|
| 1 | `train` | 기존 도구들이 통과시키고 나중에 사고로 확인된 사건과 정상 대조군으로 제안 |
| 2 | `check` | 제안에 사용하지 않은 뒤 시점에서 고정 규칙과 로컬 대조군을 비교 |
| 3 | `feedback-2`, `check-2` | 앞선 두 기간과 새 피드백을 학습에 쓰고 두 번째 검증은 새로 분리 |
| 다음 | `feedback-3`, `check-3` 등 | 번호 순서대로 반복. 이전 폴더는 수정하지 않는다. |
| 운영 | `incoming` | 최신 검증 종료 후의 활동. 미검토 경보를 발행하고 정상으로 정정된 일치 건이 있으면 해당 규칙 일시 중지 |

각 기간은 앞선 판정까지 모두 끝난 뒤 시작하며 사건 ID를 재사용할 수 없다. `incoming`은 선행 신호까지 포함한 완성된 스냅숏으로 교체한다. 이미 알린 ID는 다시 발행하지 않는다. 일시 중지된 오탐과 선행 사건은 검토 시각과 함께 다음 피드백에 포함한다. 검증 결과를 본 뒤 같은 회차에서 다시 고르지 않는다. 계획당 최대 16회, 누적 학습 5만 건, 검증과 운영 입력은 각각 5만 건까지다.

학습과 검증 모두 적중 주체와 정상 대조 주체가 각각 둘 이상 필요하다. 검증에는 양쪽에 새로운 주체가 있어야 한다. 신규 오탐, 미검토 일치, 판정 누락 일치가 있으면 거부한다. 교체 시 학습과 검증 양쪽에서 이전 보완 정탐을 전부 보존하고 정탐 추가나 오탐 감소가 있어야 한다. 기존 보안 제품의 경보·차단은 그대로 둔다.

## 자동 처리와 중지

- `author: "local"`은 결정적 비교 규칙을 쓴다. `"ai"`는 [허가된 research 경로](ai-gateway.ko.md)의 모델에 신호 종류, 시간 구간, 집계, 이전 규칙과 판정 요약만 보낸다. Claude 리뷰 사용 여부와 제안 모델 선택은 독립적이다. 실패 시 다른 방식으로 전환하지 않는다.
- 설정을 다시 읽은 Defender에서 `automatic`을 켠 계획만 기본 300초마다 학습과 운영 입력을 확인한다. 자동 AI에는 학습·연구 권한과 예산, 활성화된 `evolve` 타이머가 필요하다. 모델 호출 실패는 같은 자료로 자동 재시도하지 않는다. 설정을 확인한 관리자는 `learn`으로 다시 요청할 수 있다.
- `approvals show ID`로 근거를 확인하고 권한 있는 담당자가 기존 승인 경로나 CLI로 승인·거절한다. 결정이 저장돼도 작업자가 원본 결정, 유효 시간, 계획, 근거와 검증 결과를 재확인하기 전에는 활성화되지 않는다. 로컬 홈과 CLI 접근은 관리자에게만 허용한다.
- `adapt status NAME`은 최근 경보 100건과 처리 결과를 보여 준다. 설정된 채널에는 경보 수를 보낸다. `adapt withdraw NAME`은 대기 요청을 취소하고 해당 보완 경보를 중단한다. [업데이트 승인](response.ko.md)과 중앙 차단 정책은 별도 절차를 유지한다.

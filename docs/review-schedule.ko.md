# 한정된 검토 시간에 어떤 사건을 먼저 볼까

`immunity review-schedule`은 닫힌 기록에서 담당자가 확인할 사건을 고른다. **정책 교체 전에 기존에 잡은 위험이 검토에서 밀려났는지 확인한다.** 로컬 파일만 읽는다. 외부 전송, 자동 판단, 차단, 설치, 승인을 수행하지 않는다.

[실험 결과](hyperagents.ko.md#검토-시점과-대상을-바꾸면-서로-다른-위험을-더-일찍-발견하는가) · [선택 코드](../src/dynamic_immunity/immune/schedule.py) · [비교와 검토표](../src/dynamic_immunity/control/review_schedule.py)

## 같은 검토 수로 바꾸기 전후를 비교하기

기존 [연결 기록과 검토표](network-transfer.ko.md)를 보관한 환경에서 다음과 같이 시작한다.

```sh
immunity review-schedule flows.jsonl --flows --burst-budget --compare original --show-references
```

- `--burst-budget`은 기존 시간 조건이 실제로 검토를 허용한 5분 구간만 쓴다. **생략하면 비어 있지 않은 모든 5분 구간에 한 건씩 배정하므로 검토량이 늘 수 있다.** 한 구간에서 어떤 사건이 먼저 선택될지는 마감할 때 결정한다.
- `--compare original`은 한 발신지의 앞선 연결 12건이 120초 안에 모인 첫 연결을 기준으로 삼는다. `--compare multiscale`은 고정한 여러 시간 조건, `--compare sample`은 구간 안에서의 의사난수 표본과 비교한다. `original`만 원래 방식 그대로다. 나머지와 후보는 기록마다 다섯 번째 검토를 공통 표본으로 배정한다. 표본은 행 순서에 의존하는 재현용으로 추첨의 비밀성은 보장하지 않는다.
- 후보는 기본적으로 고정한 여러 시간 조건을 쓴다. `--policy weights.json`으로 제한된 수치만 교체할 수 있다. 입력은 `fields`에 [FIELDS](../src/dynamic_immunity/immune/schedule.py)의 순서 그대로인 이름 16개, `weights`에 각각 −64~64인 정수 16개를 담은 JSON 객체다. 실행 코드나 학습기 자체를 가져오지 않는다.
- `--show-references`에서만 로컬 행 번호와 검토표 지문을 보여 준다. `line`, `ticket`은 후보, `baseline_line`, `baseline_ticket`은 기준이다. 기준에 배정이 없던 구간은 뒤의 두 필드가 없다. `more`가 참이면 같은 파일과 옵션에 `--after`와 마지막 후보 행 번호를 추가한다. 한 번에 최대 200건을 보여 주며 집계는 전체 기록을 대상으로 한다.

클라우드나 업무 활동을 비교하려면 `--flows`를 생략한다. 줄마다 JSON 객체 하나에 `closed`는 완료된 시각의 정수 초, `actor`, `peer`, `action`은 각각 주체, 상대, 행위를 일관되게 가명 처리한 64자리 소문자 16진수로 넣는다. 서로 다른 조직과 기록의 이력을 섞지 않는다. `--flows`는 [연결 형식](network-review.ko.md#현장에서-직접-비교하기)의 발신지·상대·서비스를 사용한다.

시각은 오름차순이며 같은 초의 행은 서로를 이력으로 볼 수 없다. 각 사건 직전 같은 주체의 최대 12개 사건과 직전 한 시간의 활동 구간을 본다. 시간 간격, 반복, 낯선 상대와 행위 등의 지표를 가중 합산한다. 동점은 먼저 들어온 행이 이긴다. 입력당 최대 천만 행, 구간당 50만 행, 주체 100만 개다. 동일 시각의 순서와 과거 기록을 보존한다. 입력의 가명과 판정 자료를 비공개로 관리한다.

## 판정을 반영할 때

```sh
immunity review-schedule flows.jsonl --flows --burst-budget --compare original \
  --feedback proposed.jsonl --baseline-feedback prior.jsonl
```

판정 파일은 줄마다 `ticket`, `reviewed_at`과 `verdict`를 가진다. 각각 해당 검토표 지문, 구간 마감 이상 현재 이하의 정수 초, `incident` 또는 `normal`이다. 모르면 제출하지 않는다. 기준과 후보는 별도 파일로 유지한다. 기준에 해당하는 행도 실제로 판정해야 한다.

- 연결 형식과 `original`을 함께 쓰면 기존 `flow-review --event-review`의 일반 검토표를 기준 판정에 재사용할 수 있다. 다른 표는 구간의 마지막 행까지 정규화한 입력, 선택한 행, 정책과 예산에 묶인다. 지문은 대조용이며 담당자 인증은 별도로 필요하다.
- 구간 전체의 판정을 그 안의 한 사건에 옮기지 않는다. 다른 검토표, 중복 판정, 같은 행에 상충하는 두 판정은 거절한다. 판정은 결과 집계에서만 쓰며 선택 순서를 바꾸지 않는다.
- `comparison.counts`의 `kept`, `replaced`, `extra`는 유지, 교체, 추가한 검토 수다. `lost_lines`와 `new_lines`는 빠지거나 새로 들어온 실제 위험 행 수다. `lost`와 `gained`는 위험 주체 수의 변화다. `earlier`, `later`는 양쪽 모두 잡은 주체 중 첫 위험을 선택한 구간 마감이 빨라지거나 늦어진 수다. `unreviewed_pairs`가 남으면 주체와 시점에 관한 수치는 잠정치다.

| 상태 | 담당자가 확인할 사항 |
|---|---|
| `confirmed_regression` | 기존 위험 행이 빠졌거나 완전 판정에서 기존 주체를 놓치거나 늦게 잡았다. |
| `incomplete_feedback` | 아직 판정하지 않은 쌍이 있다. |
| `increased_budget` | 기준보다 검토량이 늘었다. |
| `no_confirmed_improvement` | 새 주체를 잡거나 먼저 잡은 근거가 없다. |
| `independent_validation_required` | 개선 가능성이 있다. 다른 조직과 시점의 독립 평가 및 담당자 승인이 필요하다. |

어떤 상태도 운영 변경 권한을 부여하지 않는다. 같은 주체의 후속 사건도 새로운 피해의 증거일 수 있으므로 중복을 일괄 삭제하지 않는다. 검토한 정상 사건은 업무 차단이나 오탐과 구분한다.

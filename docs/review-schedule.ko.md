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

## 매시간 한 건을 지키고 다른 한 건의 시각과 대상을 결정하기

[시간별 검토 실험](hyperagents.ko.md#검토를-보낼-시각도-학습하면-후속-경보가-개선되는가) · [시간과 대상 선택](../src/dynamic_immunity/immune/hourly.py) · [판정과 후속 경보](../src/dynamic_immunity/control/hourly_review.py)

시간마다 검토할 수 있는 사건이 두 건일 때 쓰는 오프라인 모드다. 아래 명령은 입력의 완료 시각을 기준으로 마감된 시간만 받는다. 이미 승인한 정책을 대체하지 않는다.

```sh
immunity review-schedule activity.jsonl --hourly --show-references
```

기존 연결 파일에는 `--flows`도 붙인다. 기본 5분 모드와 같은 가명 형식과 입력 한도를 적용하며, 시간당 입력은 최대 100만 행이다. 매시 정각 기준 첫 활동 구간이 끝날 때 고정된 여러 시간 조건으로 한 건을 보존한다. 나머지 후보에 대해서는 5분마다 그때까지의 최고점을 확인한다. 임계점을 넘거나 도달하면 그 시각에 선택한다. 임계점에 미달하면 예약 시각에, 아직 후보가 없으면 그 뒤 처음 후보가 생긴 구간 마감에 선택한다. 시간당 검토 수는 사건 수와 2 중 작은 값이다. 다음 시간으로 이월하지 않는다. 이 모드에서는 `--burst-budget`을 쓰지 않는다.

비교하려면 해당 버전 저장소에서 다음과 같이 연구 후보 파일을 만든다. 여기서 시험한 후보는 모두 운영 채택을 거절했다.

```sh
PYTHONPATH=src python3 - <<'PY' > trial.json
import json
from pathlib import Path
from dynamic_immunity.immune.hourly import CONTEXT, FIELDS
t = json.loads(Path("benchmarks/results/hourly-study.json").read_text())["trial"]
name = t["steps"][-1]["chosen"]["revised"]
print(json.dumps(dict(format="di.hourly.v1", context=CONTEXT, fields=FIELDS, rules=t["policies"][name])))
PY
immunity review-schedule activity.jsonl --hourly --policy trial.json --compare multiscale --show-references
```

- `rules`에는 최대 16개 조건을 둔다. 각 `gate`는 첫 활동 구간이 마감될 때 알 수 있는 여섯 가지 사실을 확인한다. 집중 활동의 유무, 주체 4개 이상, 사건 12건 이상, 첫 구간이 30분 뒤에 마감됐는지, 보존한 사건의 이력 부족, 해당 행위의 신규 여부다. −1은 무관, 0과 1은 거짓과 참이다. 일치한 규칙 중 마지막 것을 적용한다. 일치하지 않으면 고정된 여러 시간 조건을 사용한다.
- `weights`는 20개 이진 특성에 적용하는 −64~64의 정수다. 기본 16개에 보존한 사건과 주체가 다른지, 이 시간의 앞선 구간에 없던 주체인지, 이번 구간에 같은 주체의 사건이 세 건 이상인지, 보존한 사건과 행위가 다른지를 더한다. `until`은 매시 5분 마감 순서 1~12, `threshold`는 −128~128의 정수다.
- 출력 `rules`의 `matched`는 둘째 후보가 있고 조건이 맞은 시간 수, `selected`는 그 규칙을 실제 쓴 시간 수다. 직전 규칙까지 적용했을 때와 비교해 `changed_event`와 `changed_time`을 각각 센다. `no_examples`는 해당 사례 없음, `superseded`는 뒤의 규칙 우선, `no_change`는 결과 동일, `changed`는 시각 또는 대상이 바뀌었다는 뜻이다. 적용할 기회가 없는 조건을 안전하다고 판정하지 않는다.

### 판정과 후속 경보 분리

검토표에는 `issued`로 검토 시각, `protected`로 첫 검토 여부를 표시한다. `--feedback`에 검토표와 판정 시각, 결과를 앞 절의 형식으로 제출한다. `reviewed_at`은 검토를 보낸 시각 이상이어야 한다. 첫 검토표는 정책 사이에 재사용할 수 있다. 둘째 표는 해당 제안에만 귀속된다. 기준과 후보 양쪽에 필요한 판정을 각각 제출한다.

위험 검토의 판정 시각과 검토를 보낸 한 시간 뒤 중 늦은 시각을 `ready`로 둔다. 그 시각을 **엄격히 지난** 뒤 24시간 안에 같은 주체와 행위가 처음 다시 나타나면 경보 후보 한 건을 만든다. 동일한 행에 여러 근거가 모여도 한 번이다. 상대는 다를 수 있다. 정상 판정으로 이전에 확인한 위험을 취소하지 않는다. 경보는 실시간으로 전송하지 않는다.

다시 `--show-references`로 후속 행의 `warning_ticket`과 근거 `based_on`을 확인한다. 그 행을 별도로 검토해 `warning_ticket` 값을 판정 파일의 `ticket` 필드로 넣는다. 일반 검토표와 같은 형식이며 후속 행이 발생하기 전 판정은 거부한다. 경보 판정은 학습이나 다음 경보에 사용하지 않는다.

```sh
immunity review-schedule activity.jsonl --hourly --policy trial.json --compare multiscale \
  --feedback candidate.jsonl --baseline-feedback baseline.jsonl \
  --warning-feedback candidate-warnings.jsonl --baseline-warning-feedback baseline-warnings.jsonl
```

기준은 동일한 첫 검토와 정각에 고르는 고정된 둘째 검토다. `baseline`에 기준 결과를 따로 표시한다. 두 목록을 넘길 때는 `more`가 참인 목록 중 마지막 행 번호가 더 작은 쪽을 `--after`에 넣고 이미 확인한 표는 지문으로 중복을 제거한다. 두 판독에서 입력 지문이 다르거나 같은 행의 판정이 충돌하면 거부한다.

`comparison.changes`에서 기존 위험 주체·검토 행·후속 경보 손실은 `lost`, `lost_lines`, `warning_loss`다. `later`는 공통 주체를 처음 검토한 시각이 더 늦어진 수다. `incomplete`이면 미확인이 있어 수치가 잠정적이다. `confirmed_regression`은 손실·지연·정상 검토 또는 정상 경보 증가, `no_joint_improvement`는 위험 주체와 후속 정탐 양쪽에 새 이득이 없는 경우다. `independent_validation_required`도 실제 차단이나 승인을 뜻하지 않는다.

[WEB-IDS23 후속 검증](hyperagents.ko.md#web-ids23에서-시간-배분과-후속-경보-재검증)에서는 서비스가 기록되지 않은 행들이 한 범주로 묶였다. 주체가 같고 서비스가 둘 다 비어 있어도 동일한 행위라고 단정할 수 없다. 실제 자료를 연결할 때 행위의 의미와 누락 비율을 먼저 확인한다. 제품의 5분·시간당 행 한도를 넘은 기록은 연구 재생과 구분한다.

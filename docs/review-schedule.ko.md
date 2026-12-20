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

## 기존 경보를 보존하면서 추가 신호를 학습하고 검증하기

[검증 결과](hyperagents.ko.md#실제로-확인한-후속-위험에서-추가-경보의-근거를-학습할-수-있는가) · [관찰과 학습](../src/dynamic_immunity/immune/corroboration.py) · [검토표와 판정 대조](../src/dynamic_immunity/control/corroboration.py)

매시간 고르는 두 건과 기존 후속 경보를 그대로 두고 별도 근거가 있는 사건 한 건까지 더 평가한다. **모든 명령은 오프라인 전용이다.** 입력 파일은 조직 안에 보관한다. 명령은 모델 API를 호출하지 않는다. 제안이나 검토표를 운영 정책으로 설치하지 않는다.

### 추가로 볼 수 있는 사건 수집

`--hourly`와 함께 `--corroborate`에 JSON 파일을 준다. 처음에는 아래처럼 추가 경보를 하나도 내지 않는 수집용 파일을 사용한다. 저장소의 소스 또는 해당 버전 설치본이 필요하다.

```sh
PYTHONPATH=src python3 - <<'PY' > capture.json
import json
from dynamic_immunity.immune.corroboration import FIELDS
print(json.dumps(dict(format="di.corroboration.v1", fields=FIELDS, missing_action=None, stages=[])))
PY

immunity review-schedule activity.jsonl --hourly --feedback reviews.jsonl \
  --warning-feedback warnings.jsonl --corroborate capture.json --show-references
```

- 행위가 항상 기록되면 `missing_action`은 `null`이다. 행위가 비어 있을 수 있다면 수집 시 결측에 예약한 64자리 소문자 16진수 가명을 사용하고 이 필드에도 똑같이 지정한다. 실제 행위와 결측에 같은 가명을 쓰지 않는다. 프로그램은 가명만 보고 어떤 값이 결측인지 알아낼 수 없다.
- 검토 요청과 기존 경보의 판정표는 앞 절의 `--feedback`, `--warning-feedback` 형식을 그대로 사용한다. 검토 발행이나 경보가 발생한 지 한 시간 뒤와 실제 판정 시각 중 더 늦은 시각이 **완전히 지나야** 근거로 쓴다. 기존 경보 결과는 같은 주체의 최근 24시간 맥락에만 사용한다. 추가 사건의 판정은 이후 사건 선택에 쓰지 않는다.
- 확인된 위험 주체에서 판정 후 한 번 이상 앞선 초의 관측이 있고 기존 경보와 겹치지 않는 사건을 찾는다. 검토한 상대와 같거나, 최근 본 상대가 반복되거나, 직전 관측이 5분 안이거나, 최근 한 시간에 앞선 두 초 이상에서 관측됐을 때만 후보가 된다. 행위의 결측끼리 일치하는 것만으로는 후보가 될 수 없다.
- 가장 최근에 확인된 위험마다 24시간 안의 첫 해당 행만 후보로 고른다. 같은 초의 사건끼리는 이전 관측이 되지 않는다. 한 초에 여러 건이면 그 초의 마지막 사건이 이후의 비교에 남는다. 최근 관측은 최대 12개 초다. 새 위험 판정이 들어오면 독립적으로 다시 시작한다.
- `candidate_ticket`은 추가 판정표, `risk_ticket`은 근거가 된 원래 위험의 검토표다. `stage`가 0이면 보류, 양수면 처음 일치한 추가 규칙 순서다. `missing_action`은 원사건이나 후보 중 행위가 빠진 경우다. `risk_ready`와 `prior_warning_ready`는 판단에 사용한 위험 검토 및 이전 경보의 판정 이용 가능 시각이다.
- 실제 그 행을 검토해 `candidate_ticket`을 `ticket`으로, 행의 결과를 `verdict`로, 판정 시각을 `reviewed_at`으로 저장한다. 보류된 사건의 판정도 따로 남겨야 놓친 위험과 정상 대조를 확인할 수 있다. 알 수 없으면 제출하지 않는다. 이 추가 판정량은 기존 정기 검토 두 건과 별도로 관리한다.

### 실제 판정으로 다시 학습하기

아래는 공개한 개정 학습법의 제안과 채택 절차를 로컬 기록에 적용하는 예다. 이미 기각한 실험 절차를 재현하는 용도다. 외부 시험 자료를 학습에 재사용하지 않는다.

```sh
python3 - <<'PY' > plan.json
import json
from pathlib import Path
trial = json.loads(Path("benchmarks/results/corroboration-study.json").read_text())["trial"]
steps = []
for group in trial["steps"]:
    if not group["accepted"]:
        continue
    m = group["method"]
    steps.append(dict(features=list(group["pool"].values()), support=m["support"], order=m["order"]))
print(json.dumps(dict(format="di.corroboration-study.v1", rounds=steps)))
PY

immunity learn-corroboration --capture capture.json --plan plan.json \
  --history a.jsonl a-reviews.jsonl a-warnings.jsonl a-candidates.jsonl \
  --history b.jsonl b-reviews.jsonl b-warnings.jsonl b-candidates.jsonl > fitted.json
python3 -c 'import json; print(json.dumps(json.load(open("fitted.json"))["policy"]))' > policy.json
```

각 `--history`는 고정된 시간별 검토와 빈 수집 규칙으로 처리한 독립 기록 하나다. 판정이 없는 종류에는 빈 파일을 사용한다. 모든 입력이 연결 형식이면 `--flows`도 지정한다. 동일한 기록이나 같은 위험 검토표로 중복 근거를 만들 수 없다. 가명 변경으로 생긴 중복과 실제 기록 간 독립성은 담당자가 확인해야 한다. 2~32개 기록, 총 후보 50,000개 이하이며 학습 가능한 후보가 있는 기록이 두 개 이상이어야 한다.

- 한 세대에 특성 조합 최대 4개, 총 4세대까지 계산한다. 각 조합은 [FIELDS](../src/dynamic_immunity/immune/corroboration.py)에서 오름차순으로 고른 2~8개 위치다. 같은 관측 조합을 만든 사례를 모아 그 값의 실제 위험·정상 판정을 확인한다. `support`는 그중 어떤 위험을 근거로 셀지, `order`는 제안의 15개 평가값에 적용할 가중치다. 고정 방식은 각각 `"all"`과 `null`로 바꾼다.
- 입력의 마지막 사건 전까지 한 시간도 남지 않은 후보는 `pending`으로 제외한다. 나머지 중 판정이 없거나 기록 종료 시점까지 도착하지 않은 결과는 미확인으로 처리해 채택을 막는다. 운영에서 학습 시각과 평가 시각을 분리하고 후속 시험 자료를 별도 보관한다.
- 정상·미확인이 하나라도 섞인 값은 제외한다. 앞선 세대가 이미 경보한 경우를 추가 근거로 세지 않는다. 행위 정보를 가린 관측에서도 같은 주체를 중복으로 세지 않는다. 개발 시 전반의 사례만 배웠을 때 후반에 정상·미확인을 새로 잡는 제안도 기각한다. `policy`가 생기더라도 승인이 필요하다.

### 새로운 자료에서 비교

```sh
immunity review-schedule later.jsonl --hourly --compare multiscale \
  --feedback reviews.jsonl --baseline-feedback reviews.jsonl \
  --warning-feedback warnings.jsonl --baseline-warning-feedback warnings.jsonl \
  --corroborate policy.json --show-references
```

위 예는 검토와 기존 후속 경보가 두 경로에서 같으므로 같은 표를 사용한다. `--policy`로 검토 시점을 바꾸었다면 각각에 맞는 표가 필요하다. 추가 표는 적용한 제안, 원래의 위험 검토, 실제 관찰 내용과 사건에 묶이므로 수집용 표와 바꿔 쓸 수 없다. 제안의 추가 표를 판정하고 위 명령에 `--candidate-feedback later-candidates.jsonl`을 더한다.

- 전체 결과의 `warning_incident`와 `warning_normal`은 기존과 추가 경보를 합친 수다. `corroboration.counts`의 `added_*`는 추가 경보에 한정하고, `withheld_*`는 보류한 기회를 나타낸다. `fired`와 `stages`에서 어느 세대 규칙이 얼마나 적용됐는지 확인한다.
- `contrasts.rules`는 경보한 조건별, `contrasts.full`은 같은 경보들의 전체 20개 관찰값별, `contrasts.all_cases`는 보류까지 포함한 전체 관찰값별 집계다. `mixed`는 위험·정상이 함께 들어 있는 그룹 수, `incidents`와 `normals`는 그 그룹에 속하는 위험과 정상 행 수다. `unknown`은 해당 범위의 미확인 전체다. 전체 관찰값이 같아도 결과가 다르면 현재 입력만으로는 구분할 수 없다.
- `normal_warning`은 새 정상 경보, `unverified_warning`은 새 경보의 미판정, `incomplete_contrasts`는 빠진 대조 판정이다. `no_examples`, `no_additions`, `no_normal_examples`는 각각 후보·추가 경보·정상 대조 부족이다. `comparison`의 기존 두 지표 동시 개선 기준은 그대로다. 어떤 상태도 배포나 차단을 허가하지 않는다.

## 정상 활동과 비교하고 규칙 교체 전에 손실 확인하기

현재 적용하거나 검토 중인 **추가 규칙까지 포함한 상태**에서 무엇을 놓칠지 확인한다. 새 경보의 합계가 늘어도 이전 정탐 한 건이 빠지면 회귀로 표시한다. 아래 명령은 로컬에서 검토표와 결과를 비교한다. 설치나 차단 권한은 없다.

### 정상 이력을 사용하는 두 번째 형식

처음부터 평가할 때는 다음과 같이 빈 수집 설정을 만든다. 앞 절과 같은 활동 자료와 기본 경보 판정표를 사용한다. 행위가 없는 경우에는 실제 행위와 구별되는 가명을 별도로 지정한다. 아래 예에서는 숫자 0을 64번 반복한 값이다.

```sh
python3 - <<'PY' > capture-v2.json
import json
from dynamic_immunity.immune.normal_history import FIELDS
print(json.dumps(dict(format="di.corroboration.v2", fields=FIELDS, missing_action="0"*64, stages=[])))
PY
immunity review-schedule past.jsonl --hourly --feedback reviews.jsonl \
  --warning-feedback warnings.jsonl --corroborate capture-v2.json --show-references
```

매시간 정기 검토와 원래 후속 경보에서 정상으로 판정된 과거 사건만 정상 근거로 쓴다. 발행 한 시간 뒤와 실제 판정 시각을 모두 지난 시점부터 유효하다. 추가 경보 후보의 판정은 이력에 쓰지 않는다. 같은 주체의 활동이 발생한 직전 초와 정상 사건 사이의 시간 차이를 모은다. 같은 초의 다른 행으로 간격을 만들지 않는다. 최초 활동에 앞선 행이 없으면 간격을 모르는 상태로 남긴다.

- 같은 주체의 과거 90일에서 가장 최근 12개의 서로 다른 정상 발생 초를 본다. 동일 초의 정상 중 입력 순서가 가장 늦은 사건을 남긴다. 정기 검토와 기본 경보가 같은 행을 정상으로 확인했다면 먼저 도착한 판정부터 한 번만 센다.
- 원래 [20개 항목](../src/dynamic_immunity/immune/corroboration.py)에 [12개 항목](../src/dynamic_immunity/immune/normal_history.py)을 추가한다. 같은 상대와 전체 상대에 대해 간격을 구분한다. 중앙값은 짝수 개이면 가운데 두 값 중 작은 값이다. 중앙값의 1/4 이하, 절반 이상 두 배 이하, 두 배 초과, 관찰된 최솟값 미만 등을 비교한다. 시각대는 하루를 주기로 이전 정상 사건과 한 시간 이내인지 확인한다.
- 학습 계획의 형식은 `di.corroboration-study.v2`다. 3~8개 항목에 이전 정탐 이력 16, 정상 간격 유무 22, 그리고 0~15 중 행위 결측 4를 제외한 항목을 하나 이상 포함한다. 16과 22가 모두 거짓인 조건은 추가하지 않는다. 앞 절의 `learn-corroboration` 명령에서 이 계획과 같은 버전의 빈 설정, 그 설정에서 생성한 검토표를 사용한다. 전반만 학습할 때는 한 시간 지연과 실제 판정 시각이 모두 중간 시점 이전인 사례만 사용한다.
- `support`는 전체(`all`), 가리기 전(`observed`), 정상 간격 있음(`timed`), 평소 범위 이탈(`departure`), 간격 단축(`accelerated`), 이전 정탐 있음(`confirmed`), 정상 이력에 없는 상대(`new_peer`), 이전 정탐 없음(`cold`), 간격 3개 이상(`well_sampled`), 행위를 가린 근거에 추가 조건을 요구하는 `masked_shift` 중 하나다. 모두 정상·미확인 판정과의 충돌 검사는 유지한다. 처음 형식의 정책과 계획은 기존 방식 그대로 사용한다.

### 같은 업무에서 이전 규칙과 새 규칙 비교

두 규칙의 검토 시간표, 기본 경보 판정표, 행위 미기록 가명은 같아야 한다. 검토 시간표까지 비교하는 `--compare`와 동시에 사용할 수 없다. 한 번 읽은 사건을 양쪽에 보내므로 실험용 결과를 실제 운영에 반영하지 않아도 된다.

```sh
immunity review-schedule later.jsonl --hourly --feedback later-reviews.jsonl \
  --warning-feedback later-warnings.jsonl --corroborate proposed.json \
  --baseline-corroborate previous.json --show-references
```

`candidate_ticket`은 새 버전, `baseline_candidate_ticket`은 이전 버전이다. 두 규칙이 보류한 사건도 확인한다. 판정은 해당 사건에 대한 한 번의 실제 검토 결과를 사용하되 검토표마다 그 표에 맞는 식별자로 기록한다. 경보를 냈는지, 과거에 점수가 높았는지를 판정값으로 쓰지 않는다. 확정할 수 없으면 비워 둔다. 각 규칙의 `stage`와 `baseline_stage`는 0이면 보류다. 두 번째 형식의 검토표는 당시 정상으로 확인된 사건 목록에도 연결된다.

```sh
immunity review-schedule later.jsonl --hourly --feedback later-reviews.jsonl \
  --warning-feedback later-warnings.jsonl --corroborate proposed.json \
  --baseline-corroborate previous.json --candidate-feedback proposed-grades.jsonl \
  --baseline-candidate-feedback previous-grades.jsonl
```

| 결과 | 확인할 내용 |
|---|---|
| `replacement.changes` | 유지한 정탐, 잃은 정탐, 새 정탐과 각각의 정상 경보 변동이다. 한쪽이라도 판정이 없으면 `unpaired`로 분리한다. |
| `replacement.first_warning` | 기본 경보와 양쪽 모두 판정이 있는 추가 후보를 합쳐 주체별 첫 위험 경보를 비교한다. 미확인이 있으면 확정할 수 없다. |
| `replacement.baseline` | 이전 규칙의 단계별 성적이다. 입력과 판정이 맞지 않으면 비교를 거부한다. |
| `corroboration.normal_history.controls` | 정상 간격 유무와 행위 결측 여부가 같은 집단별로 경보한 수와 보류한 정상 수를 본다. 해당 집단에서만 정상 사례가 없으면 `missing_normal_controls`로 표시한다. |
| `corroboration.contrasts` | 경보한 같은 사건을 선택 조건(`rules`), 원래 20개(`original`), 전체 32개(`full`)로 비교한다. 보류를 포함한 전체는 `original_all`, `all_cases`다. |

`replacement.state`가 `incomplete`이면 판정이 빠져 있다. 이전 위험 경보 손실이나 지연, 새 정상 경보가 있으면 `confirmed_regression`이다. 새 정탐이 없으면 `no_additional_gain`이다. 어떤 결과도 운영 승인을 대신하지 않는다. [같은 입력을 사용한 검증과 실패 사례](hyperagents.ko.md#판정이-끝난-정상-활동과-속도를-비교하면-혼합된-사례가-갈리는가)를 참고한다.

## 확인된 오탐으로 미승인 규칙 교정하기

`learn-corroboration --parent`는 두 번째 형식의 기존 추가 규칙과 해당 규칙에 발급한 검토표를 받는다. 기본 검토와 기본 경보는 유지한다. 이 명령은 범위가 정해진 학습 계획을 로컬에서 실행한다. 모델을 호출하거나 실행 중인 서비스의 설정을 바꾸지 않는다.

1. `review-schedule --hourly --corroborate parent.json --show-references`에 기록별 입력과 정기 검토·기본 경보의 판정표를 함께 준다. 기존 후보 중 경보를 보낸 행과 보류한 행을 모두 독립 판정한다. 앞 절의 빈 수집용 규칙으로 만든 표는 이 단계에 쓸 수 없다.
2. 대조할 관찰값과 근거 기준을 정한다. 계획의 예는 아래와 같다. 운영에서 쓸 권장 정책이 아니다.
3. 기존 후보로 수집한 독립 기록을 2~32개 준비한다. 같은 검토표나 같은 입력 기록을 중복 근거로 쓰지 않는다. 관찰값 32개의 순서는 [기존 정의](../src/dynamic_immunity/immune/normal_history.py)를 유지한다.

```json
{
  "format": "di.correction-study.v1",
  "rounds": [
    {"features": [[0, 1, 2, 3, 23, 25], [5, 6, 13, 15, 24, 27]], "support": "two", "order": "balanced"}
  ]
}
```

```sh
immunity learn-corroboration --parent parent.json --plan plan.json \
  --history a.jsonl a-reviews.jsonl a-warnings.jsonl a-candidates.jsonl \
  --history b.jsonl b-reviews.jsonl b-warnings.jsonl b-candidates.jsonl > fit.json
python3 -c 'import json; print(json.dumps(json.load(open("fit.json"))["policy"]))' > corrected.json
```

**한 번에 4세대, 세대마다 4개 조합까지** 검토한다. 조합은 서로 다른 항목 번호 2~8개를 오름차순으로 지정한다. 출발 규칙이 같은 단계와 값에서 경보한 사례 안에서 더 세밀하게 나눈다. 보류했던 사건은 별도로 묶는다. 경보를 줄이려면 원래 같은 조건 안에 보존 대상인 정탐이 있어야 한다. 오판을 교정할 세부 조건에 반대 판정이나 미확인이 섞이면 버린다. 신규 경보에는 이전 기본 경보의 정탐 이력이나 비교할 정상 간격이 필요하다.

- `support`의 기본값으로 쓰는 `two`는 전반에 판정이 도착한 서로 다른 기록·주체 쌍 두 개 이상을 요구한다. `three`는 세 쌍 이상, `separate`는 기록 두 개 이상, `margin`은 같은 원래 조건의 반대 사례와 선택 항목 두 개 이상이 다른 경우다. `reproduced`는 서로 다른 기록 두 개 이상과 전후반 각 두 쌍 이상을 요구한다. 모두 전반에 학습하고 후반에도 교정할 오판이 있는 조건만 채택한다. 전후반 모두 선택에 쓴 자료다.
- `order`는 `balanced` 전체 교정 수, `protect` 정상 복구, `recover` 추가 정탐, `breadth` 적용 기록 수, `time` 후반의 교정 수 중 어떤 항목을 우선할지 지정한다. 계획에는 `support`와 `order`를 모두 명시한다.
- `before`와 `after`는 학습에서의 추가 경보 결과다. `inseparable`은 같은 32개 값에 위험·미확인도 있어 안전하게 지울 수 없는 오탐이다. `removable`과 `recoverable`은 이 기록의 정답이 모두 주어졌을 때의 이론적인 상한이다. `rounds`의 `rejected`는 전반에서 제안한 뒤 탈락한 세부 조건 수다. `future_losses`, `future_false`, `future_unknown`은 걸러내기 전 제안의 개발 후반 손실이다.
- 출력 `policy`는 세 번째 형식이다. 원래 규칙과 순서가 있는 교정 조건을 함께 보관한다. 경보 후보의 `original_stage`와 `stage`로 교정 전후를 비교한다. `correction`은 적용한 교정 순서이며 0이면 적용하지 않은 경우다. 교정 규칙을 다시 학습하려면 같은 출발 규칙과 그 규칙으로 수집한 새 판정 이력을 사용한다.

다음 기간과 별도 환경에서는 앞 절처럼 `--corroborate corrected.json --baseline-corroborate parent.json`과 각 버전에 맞는 별도 판정표를 사용한다. 새 오탐과 사라진 정탐을 합쳐 판단하지 않는다. `fit.json`이 생겨도 배포가 허용되지 않는다. [개별 손실과 개선 가능성 검증](hyperagents.ko.md#첫-세대가-만든-오탐을-다음-세대가-고칠-수-있는가)을 참고한다.

## 교정 후보가 실제로 다른 결정을 내릴 수 있는지 점검하기

새 형식 `di.selection-study.v1`은 여러 기록에서 반복되는 교정 조건을 같은 목록에 모은다. 먼저 빈 `rounds`와 `null`인 `catalog`로 아래 예시를 `preview.json`에 저장한다. 항목 번호는 위의 32개 관찰값 순서를 따른다.

```json
{
  "format": "di.selection-study.v1",
  "bank": [[0, 1, 2, 3, 23, 25], [5, 6, 13, 15, 24, 27]],
  "rounds": [],
  "catalog": null
}
```

```sh
immunity learn-corroboration --parent parent.json --plan preview.json \
  --history a.jsonl a-reviews.jsonl a-warnings.jsonl a-candidates.jsonl \
  --history b.jsonl b-reviews.jsonl b-warnings.jsonl b-candidates.jsonl \
  --check-coverage c.jsonl c-reviews.jsonl c-warnings.jsonl > choices.json
```

- 과거 기록은 2~32개, 판정할 후보는 합계 5,000건까지다. 조합은 최대 32개, 세부 조건은 최대 256개다. 기록 하나를 빼고 다시 학습한 뒤 빠진 기록에서 같은 오판을 실제로 바로잡는지 본다. 두 기록 이상에서 재현한 조건만 `menu`에 남긴다.
- `preflight.options`는 과거 기록에서 서로 다른 결정을 내리는 선택지 수다. 같은 행을 바꾸는 두 조건은 한 번만 센다. `recoverable`과 `removable`은 모든 조건을 합친 개발 기록 내 교정 가능량이다. 네 번의 선택으로 다 교정할 수 있다는 뜻은 아니다.
- 선택 사항인 `--check-coverage`에는 별도 사전 관찰 기간의 기록과 정기 검토·기본 경보 판정만 준다. 최대 32개 기록과 추가 후보 50,000건을 합쳐 한 환경을 점검한다. 서로 다른 환경은 따로 실행한다. 후보 정답은 받지 않는다. 최종 시험 자료는 따로 남겨 둔다.
- `coverage.rows`는 후보 수, `with_reference`는 앞선 정탐 또는 정상 간격이 있는 수, `reachable`은 하나 이상의 조건이 바꾸는 후보 수다. `active_conditions`는 작동하는 조건 수, `options`는 서로 다른 변경 수다. 이 값들로 정탐·오탐은 알 수 없다. 점검 결과는 학습이나 추천에 들어가지 않는다.
- 어느 쪽이든 선택지가 두 개 미만이면 `insufficient_choices`다. 이때 모델 호출을 보류하고 누락된 관찰 근거와 검토 범위를 확인한다. 점검은 `policy`를 만들지 않는다.

선택이 가능하면 `choices.json`의 `catalog` 값을 계획에 복사한다. `rounds`에 1~4단계를 넣고 같은 과거 기록으로 `--check-coverage`를 빼고 다시 실행한다. 과거 기록·판정·출발 규칙·후보 목록이 달라지면 다시 점검한다. 각 단계는 한 조건을 선택하거나 보류한다.

```json
{"method":"replication","votes":[],"reveal":3}
```

- `volume`은 교정 수를, `replication`은 다른 기록에서의 재현 횟수를 우선한다. 두 방법 모두 `votes`를 빈 배열로 둔다.
- 숫자 방식의 `method`에는 `weights`(출력 `metrics` 순서의 정수 16개, 각각 −32~32), `minimum`(최소 재현 기록 수 2~8), `distance`(반대 사례와 다른 관찰 항목의 최소 개수 0~4)를 준다. `votes`에는 목록의 추천 번호를 최대 세 개 넣는다. 추천은 한 항목의 가중치에만 작용한다. 근거 기준을 통과하고 점수가 양수인 조건 중 최고점을 선택한다.
- `reveal`은 마지막 다섯 통계의 공개 범위다. 0은 모두 숨김, 1은 후반 오류, 2는 기록을 뺀 시험의 정탐 손실·새 오탐·미확인까지, 3은 성공 수도 포함한다. 비공개 항목은 계산할 때 0으로 둔다.
- 출력이 `normal_warning`이면 개발 기록에서 정상 경보가 남았다. `independent_validation_required`도 배포 승인 상태가 아니다. 후보가 있을 때만 `policy`를 분리해 새 기록과 다음 시점에서 위의 교체 검증을 한다. [판정 예시와 한계](hyperagents.ko.md#실패를-반영한-선택이-다른-환경에서도-작동했는가)를 참고한다.

## 위험 판정 전후의 순서를 비교하기

같은 32개 관찰값에 정상과 위험이 섞여 있다면, 서로 다른 시점에서 대상과 행위가 바뀌는 순서를 비교할 수 있다. 이 과정은 오프라인으로 실행한다. 기존 검토 일정과 기본 경보, 출발 규칙의 경보는 그대로 남는다. 모델을 호출하거나 서비스 설정을 수정하지 않는다.

### 1. 기존 규칙을 유지한 채 새 판정표 만들기

`order-capture`에 두 번째 형식의 미승인 출발 규칙을 준다. 기존 파일과 다른 이름으로 저장한다. 네 번째 형식은 원래 규칙과 64개 관찰값의 순서, 비어 있는 `extensions`를 포함한다.

```sh
immunity order-capture --parent parent.json > capture-order.json
immunity review-schedule a.jsonl --hourly --feedback a-reviews.jsonl \
  --warning-feedback a-warnings.jsonl --corroborate capture-order.json \
  --show-references > a-opportunities.json
```

기록별로 검토표를 확인하고 경보와 보류 사례를 모두 판정한다. 후보의 `candidate_ticket`으로 별도 판정표를 만든다. 버전이나 입력이 달라지면 새 검토표를 발급한다. 이전 형식의 후보 판정표를 재사용하면 거부된다. `more`가 참이면 앞서 설명한 `--after`로 나머지 항목을 확인한다.

| 관찰 지점 | 실제로 사용하는 행 |
|---|---|
| B | 위험으로 확인된 사건보다 앞선 직전 초의 마지막 행 |
| R | 정기 검토에서 위험으로 확인한 사건 |
| M | R보다 뒤이며 판정이 유효해진 시점까지 들어온 마지막 행 |
| P | 판정이 유효해진 뒤 현재보다 앞선 직전 초의 마지막 행 |
| X | 지금 판단할 후속 후보 |

판정은 발급 후 한 시간과 실제 판정 시각 중 늦은 때를 지나야 유효하다. X와 같은 초의 다른 행은 P를 대신하지 않는다. 비교할 행이 없거나 행위가 누락되면 이를 같거나 다른 행위의 증거로 세지 않는다. 새 항목은 행의 존재, 대상과 확인된 행위의 일치 여부, 이탈과 복귀, 전환의 반복·역전, B에서 R과 P에서 X까지 경과 시간의 비율을 다룬다. 항목 순서는 [정의 파일](../src/dynamic_immunity/immune/episode_order.py)에서 확인할 수 있다.

### 2. 추가 경보를 평가할 기회가 있는지 보기

`corroboration.order`에서 아래 수치를 확인한다. 단계별 수에는 현재 보고서에 제공한 판정만 반영된다.

| 값 | 뜻 |
|---|---|
| `confirmed` | 위험으로 판정된 정기 검토 수 |
| `continued` | 판정 후 24시간 안에 같은 주체의 활동이 이어진 횟수 |
| `two_seconds` | 판정 후 서로 다른 두 시점 이상에 활동이 있었던 횟수 |
| `candidates` | 기본 경보와 겹치지 않고 실제 추가 판단까지 도달한 횟수 |

같은 주체에 새 위험 판정이 유효해지면 앞선 판정의 관찰 기간은 끝난다. `previous`, `sequence`, `intervals`에는 각각 기존 값, 기존 값과 순서, 기존 값과 간격을 함께 썼을 때 판정이 섞이는 건수가 나온다. 전체 64개 값의 결과는 `corroboration.contrasts.all_cases`다. 이 수치가 줄어도 새로운 환경에서 안전하게 경보할 수 있다는 보장은 없다.

### 3. 근거 점검과 학습

`preview-order.json`에 아래 내용을 저장한다.

```json
{"format":"di.episode-order-study.v1","rounds":[]}
```

```sh
immunity learn-corroboration --parent capture-order.json --plan preview-order.json \
  --history a.jsonl a-reviews.jsonl a-warnings.jsonl a-order-labels.jsonl \
  --history b.jsonl b-reviews.jsonl b-warnings.jsonl b-order-labels.jsonl \
  --check-coverage c.jsonl c-reviews.jsonl c-warnings.jsonl > order-check.json
```

기록은 2~32개, 학습 후보는 5,000건까지다. 선택 사항인 `--check-coverage`는 앞 절처럼 개발과 별개인 사전 관찰 기간에서만 사용한다. 후보 정답은 제출하지 않는다. 빈 계획에서만 쓸 수 있다. 후보가 없으면 `no_examples`, 보류된 위험과 정상 중 한쪽이 없으면 `missing_contrasts`, 실제 변경이 두 가지 미만이면 `insufficient_choices`다. 이 경우 유료 요청을 보류한다.

근거가 충분하면 `rounds`에 아래와 같은 단계를 최대 네 개 넣고 같은 기록에서 `--check-coverage` 없이 다시 실행한다.

```json
{"selector":"records","proposals":[],"visible":true}
```

- 기본 후보는 기존 항목 하나와 새 항목 하나를 조합한다. 각 단계에서 `proposals`로 0~2개 조합을 추가할 수 있다. 한 조합은 0~31과 32~63 양쪽에서 최소 하나씩 뽑은 서로 다른 번호 2~6개를 오름차순으로 나열한다.
- 선택한 기존 항목이 같은 정상 대조가 있어야 한다. 새 항목을 붙인 뒤에도 정상이나 미확인이 섞인 조건은 버린다. 이미 경보하는 행을 제외한 뒤에도 서로 다른 기록 두 개 이상에서 위험이 확인돼야 한다.
- `selector`는 교정 수 우선인 `volume`, 재현 기록 수 우선인 `records`, 또는 `minimum`(기록 수 2~6), `both`(전반과 후반 모두 요구하는지), `weights`(출력 `metrics` 순서의 −32~32 정수 12개)를 가진 객체다. `visible`이 거짓이면 기록 제외 오탐·미확인·성공 통계 세 개를 순위 계산에서 가린다.
- 한 단계에서 조건 하나를 더하거나 보류한다. `policy`가 있는 경우에만 파일로 분리해 다음 기간에서 별도 판정한다. `extension`이 0이면 추가한 조건의 경보가 아니다. `normal_warning`이면 기존 규칙까지 포함해 정상 경보가 남아 있다.

교체 검증에는 새 규칙과 해당 판정표를 주고 `--baseline-corroborate parent.json`과 원래 판정표를 함께 준다. 정탐이나 최초 시각을 잃거나 새 정상 경보가 있으면 `confirmed_regression`이다. [개발과 이후 기간의 차이](hyperagents.ko.md#같은-입력의-위험과-정상을-사건-순서로-구분할-수-있는가)를 확인한다. 운영 변경에는 독립 검증과 담당자 승인이 필요하다.

## 같은 우선순위에서 다음 검토 대상으로 무엇을 고를지 학습하기

`review-schedule --hourly --policy`에서 `di.hourly-acquisition.v1` 형식을 사용하면 이전 검토 결과로 두 번째 자리를 고를 수 있다. 첫 검토의 사건과 시각, 두 번째 마감 시각, 기존 최고점은 유지한다. 동점이 없으면 선택이 달라지지 않는다. 이 기능은 로컬 검토용이며 모델을 부르지 않는다.

### 1. 과거 판정을 어느 범위에서 모을지 지정하기

아래는 [동점 검증](hyperagents.ko.md#동점에서-다른-사례를-검토하면-주체와-경보를-지킬-수-있는가)의 위험 우선 비AI 대조다. 운영에 승인된 정책이 아니다. 예를 들어 `ties.json`으로 저장한다.

```json
{
  "format": "di.hourly-acquisition.v1",
  "projection": [0, 1, 3, 5, 6, 7, 13, 15],
  "detail": [0, 1, 3, 4, 7, 8],
  "minimum": 2,
  "days": 7,
  "weights": [2, 5, 1, 1, 0, 0, 2, 0, 0, 0],
  "margin": 0
}
```

| 항목 | 의미 |
|---|---|
| `projection` | 기존 검토 관찰값 16개 중 같은 집단으로 묶을 번호 2~8개 |
| `detail` | 추가 관찰값 12개 중 그 집단을 더 세분화할 번호 1~6개 |
| `minimum` | 집단별 위험 비율을 적용하기 위한 최소 판정 수 1~12개 |
| `days` | 효력이 생긴 판정을 참조할 기간 1~30일 |
| `weights` | 아래 순서에 맞는 −16~16 정수 열 개 |
| `margin` | 기존 후보의 점수보다 더 높아야 할 기준 0~3,200 |

번호는 0부터 시작하고 오름차순으로 한 번씩만 쓴다. [기존 16개 항목](../src/dynamic_immunity/immune/schedule.py)은 활동 간격과 기록 길이, 새 대상과 행위 등을 나타낸다. [추가 12개 항목](../src/dynamic_immunity/immune/acquisition.py)은 직전 대상·행위·둘 모두의 일치, 대상·행위의 복귀, 대상·행위의 연속, 간격 단축·증가·유지, 앞선 두 시점 존재, 행위 누락 순서다. 같은 초의 사건은 서로를 직전 사례로 쓰지 않는다. 일반 활동에서 64자리 0인 행위는 추가 순서 비교에서 결측으로 둔다.

열 개의 가중치는 집단 위험률, 세분화한 집단의 위험률, 두 비율의 절대 차이, 양쪽 판정 존재, 새 세부 유형, 두 집단의 다수 판정 차이, 위험만 확인한 세부 집단, 처음 보는 집단, 짧은 시간의 집중 활동, 직전 대상과 일치하지 않음 순이다. 직전 대상이 없는 행도 마지막 항목이 참이 된다. 비율은 위험과 정상에 한 건씩 더해 백분율의 정수 부분을 구한다. 표본이 부족하면 집단은 50, 세부 집단은 상위 집단의 값을 쓴다. 논리값은 0 또는 100이다. 점수 차이가 기준과 같으면 기존 검토를 유지한다.

### 2. 실제 선택한 행의 판정만 돌려주기

```sh
immunity review-schedule events.jsonl --hourly --policy ties.json \
  --show-references > pending.json
```

원본을 닫힌 시간까지 누적해 읽고, 발급한 검토표의 판정이 올 때마다 같은 명령에 `--feedback selected.jsonl`을 추가해 다시 계산한다. 효력이 생긴 판정이 바뀌면 그 뒤의 두 번째 검토표가 달라질 수 있다. 실제로 발급한 표와 시각을 보존한다. 이전 판정 이력에 묶인 표를 새 선택에 가져오면 거부한다. 한 번에 모든 후속 표를 미리 확정하지 않는다. 첫 검토표는 원래 일정과 같은 표를 사용한다.

선택에 사용하는 판정은 발급 한 시간 뒤와 실제 검토 완료 중 늦은 시각을 **지난 뒤**에만 읽는다. 후속 경보의 판정은 결과 평가에만 쓴다. 다른 경로가 고른 행이나 검토하지 않은 행의 정답을 학습에 넣지 않는다.

### 3. 합계가 좋아져도 잃은 경보가 있는지 확인하기

```sh
immunity review-schedule events.jsonl --hourly --policy ties.json \
  --feedback selected.jsonl --warning-feedback selected-warnings.jsonl \
  --compare multiscale --baseline-feedback original.jsonl \
  --baseline-warning-feedback original-warnings.jsonl
```

- `acquisition.counts`는 최고점 동점 수(`ties`), 28개 값이 다른 후보가 함께 있던 수(`distinct`), 실제 변경 수(`changed`)를 표시한다. `informed`와 `changed_with_history`는 당시 참조 기간에 효력이 생긴 판정이 한 건 이상 있었는지를 센다. 이번 선택에 특정 판정이 원인이었다는 의미는 아니다.
- `acquisition.original`과 `refined`는 16개와 28개 관찰값의 동일 입력에 양쪽 판정이 섞인 수다. 위험이 확인된 뒤에만 쓰는 별도 후속 관찰 32개·64개와 구분한다.
- `comparison.changes`에 새 검토와 대체된 위험, 주체별 검토 시각과 후속 정탐 손익이 나온다. `comparison.warnings`는 사라진 오탐과 새 오탐, 처음 경보한 주체의 이득·손실·시각 변화를 별도로 표시한다. 한 정상 경보가 사라져도 다른 정상 행에 새 경보가 생기면 기각한다.
- 판정 누락은 `incomplete`, 기존 보호 손실은 `confirmed_regression`, 공동 이득 부족은 `no_joint_improvement`다. 수치가 좋아져도 독립 검증과 담당자 승인이 필요하다.

## 보류한 혼합 사례를 다시 학습하기

검토 기회를 바꾸면 원래 발견한 위험을 잃을 수 있다. 이 기능은 지난 검토의 정답이 도착한 뒤 **기존 경보가 보류한 사례**에서만 추가 조건을 학습한다. 네 번째 형식의 비교안(`di.corroboration.v4`)에서 시작한다. 기존 순서 조건이 있어도 된다. 운영 배포나 모델 호출은 수행하지 않는다.

`--history` 하나는 서로 다른 기록 하나다. 사건·검토 판정·기본 경보 판정·후속 후보 판정을 이 순서로 제공한다. 앞의 `fit_records`개는 학습에, 나머지는 시간상 뒤의 확인에 쓴다. 학습의 마지막 시각보다 확인의 첫 시각이 늦어야 한다. 각 기록은 독립적으로 관찰을 시작한다. 같은 파일이나 같은 근거를 중복 집계하지 않는다. 검토, 경보와 후보 판정은 모두 해당 비교안과 입력의 검토표에 맞아야 한다.

먼저 `preview.json`에 다음 내용을 저장한다.

```json
{"format":"di.rehearsal-study.v1","fit_records":1,"rounds":[]}
```

```sh
immunity learn-corroboration --parent v4.json --plan preview.json \
  --history fit.jsonl fit.review fit.warning fit.candidate \
  --history check.jsonl check.review check.warning check.candidate \
  --check-coverage later.jsonl later.review later.warning
```

- `support`에서 기존 입력이 같은 정상과 섞인 위험(`mixed`), 추가 관찰로 구분된 위험(`separated`), 서로 다른 주체에 반복된 위험(`replicated`)과 학습할 수 있는 위험 패턴 수(`anchors`)를 확인한다. 위험 패턴이 둘 미만이거나 확인 기간의 보류 정상이 없으면 학습을 보류한다.
- 선택 사항인 `--check-coverage`에는 확인 기간 뒤의 별도 기록을 준다. 이때 후속 후보의 정답은 받지 않는다. `reach.future.upper_bound`는 앞서 학습 가능한 기존 입력 32개 조합이 같은 기회의 수다. 0이면 현재 방식으로 추가할 수 있는 경보가 없다. 양수여도 위험 사건이거나 실제로 경보한다는 보장은 없다. 이 결과를 보고 조건을 바꿨다면 해당 기록은 개발에 사용한 것이다.
- 미리보기에서 `policy`는 항상 `null`이다. 다른 기록으로 학습할 때는 그 기록의 판정표를 새로 준비한다.

예를 들어 아래 계획을 `plan.json`으로 저장한다. 앞의 명령에서 `--plan plan.json`으로 바꾸고 `--check-coverage`와 그 인자를 뺀다.

```json
{
  "format": "di.rehearsal-study.v1",
  "fit_records": 1,
  "rounds": [
    {"features":[36,40,60,62], "minimum":2, "weights":[0,2,1,1,0,0,0,0,1,0]}
  ]
}
```

각 회차에 현재 조건이 놓치는 위험 패턴 하나를 고른다. 최대 네 번이며 기각한 패턴을 재사용하지 않는다. `minimum`은 2~6명의 서로 다른 주체 수다. `features`는 기존 32개 항목에 더할 순서·간격 항목 번호 32~63을 중복 없이 오름차순으로 지정한다. 학습 자료에서 정상이나 미확인을 포함하면 64개 모두가 일치해야 한다. 확인 기간에 새로운 정탐이 있으면서 오탐·미확인은 없을 때만 추가한다.

`weights`의 각 정수는 −16~16이다. 순서대로 패턴 사례 수, 주체 수, 기록 수, 일수, 기록 후반 사례 수, 마지막 관찰로부터 지난 일수의 음수, 기존 입력이 같은 정상 수, 해당 정상의 세부 패턴 수, 새로 포함한 학습 위험 수, 64개 일치로 좁힌 여부에 곱한다. 합계가 높으면 먼저 확인한다. 각 회차에서 같은 부모와 관찰 항목에 첫 회의 학습법을 적용했을 때와 비교해 `different_selection`은 재학습한 패턴 차이, `different_policy`는 실제 채택된 규칙 차이를 나타낸다.

채택한 조건이 있으면 `policy`에 다섯 번째 형식의 비교안이 생긴다. 기존 조건이 먼저 적용된다. 이 객체만 `v5.json`에 저장한 뒤 사용하지 않은 검증 기록에서 다음과 같이 대조한다. 각 판정은 해당 버전으로 발급한 표에 따로 연결한다. `--show-references`에서 새 규칙이 실제로 경보한 순서는 `replay`로 확인한다.

```sh
immunity review-schedule verify.jsonl --hourly \
  --feedback verify.review --warning-feedback verify.warning \
  --corroborate v5.json --candidate-feedback verify.v5 \
  --baseline-corroborate v4.json --baseline-candidate-feedback verify.v4
```

`replacement.changes`의 정탐 손실과 신규 오탐, `replacement.first_warning`의 주체 손실과 지연을 확인한다. 기존 오탐이 남아도 안전하다고 간주하지 않는다. 수치가 개선된 비교안도 독립 검증과 담당자 승인 전에는 운영 환경에 적용하지 않는다.

## 이전 관찰에서 어떤 차이를 허용할지 학습하기

같은 유형의 위험이 한 번은 사건 직후, 한 번은 한참 뒤에 발생할 때 기존 관찰이 전부 일치해야만 경보하는 방식은 한쪽을 놓칠 수 있다. 이 기능은 기존 검토와 경보는 유지하면서 어떤 차이를 허용해도 정상과 구분할 수 있는지 검사한다.

`di.corroboration.v4` 형식의 비교안과 해당 버전으로 판정한 독립 기록을 준비한다. 이전 순서 조건은 그대로 유지한다. 다음 예시는 세 기간에 기록이 한 개씩 있는 경우다. 한 기간에 1~16개씩 넣을 수 있다. 첫 `fit_records`개가 학습, 다음 `feedback_records`개가 오류 확인, 나머지가 채택 확인이다. 한 기간의 마지막 기록이 완전히 끝나고 다음 기간이 시작해야 한다. 세 기간의 기록은 중복될 수 없다. 후보 수는 판정 대기까지 합쳐 50,000건 이하다.

```json
{
  "format": "di.invariance-study.v1",
  "fit_records": 1,
  "feedback_records": 1,
  "rounds": [
    {"detail":[61], "drop":[48,141,255], "minimum":2, "rank":"contrasts"},
    {"detail":[45], "drop":[16,32,48], "minimum":2, "rank":"contrasts"}
  ]
}
```

```sh
immunity learn-corroboration --parent v4.json --plan context.json \
  --history fit.jsonl fit.review fit.warning fit.candidate \
  --history feedback.jsonl feedback.review feedback.warning feedback.candidate \
  --history check.jsonl check.review check.warning check.candidate
```

`detail`은 기존 64개 중 순서·간격 항목 번호 32~63을 1~12개, 오름차순으로 지정한다. `drop`에는 서로 다른 조합 세 가지를 넣는다. 각 조합은 아래 번호의 합이다. 예를 들어 48은 경과 시간(16)과 위험 확정 반복 여부(32)의 차이를 허용한다.

| 번호 | 일치 조건에서 뺄 수 있는 묶음 | 기존 항목 번호 |
|---:|---|---|
| 1 | 상대 일치 | 0, 1 |
| 2 | 행위 일치 | 2, 3 |
| 4 | 직전 활동과 간격 | 5~7 |
| 8 | 활동량·상대 수·행위 수 | 8~12 |
| 16 | 확정 이후 경과 시간 | 13, 14 |
| 32 | 위험 확정 반복 여부 | 15 |
| 64 | 간격의 규칙성 | 19 |
| 128 | 정상 관찰의 분포와 시각 | 20, 21, 23~31 |

행위 정보 누락(4), 앞선 정탐·오탐(16·17), 중간 정상 판정(18), 정상 간격 근거 유무(22)는 유지한다. 기존처럼 선행 정탐 또는 정상 간격 근거가 있어야 한다. `minimum`은 서로 다른 주체 2~6개다. 남긴 항목이 같은 정상 사례와 대조하고 새 관찰까지 같으면 정상이나 미확인 한 건도 거부한다. 서로 다른 원래 조합 두 개 이상에서 위험이 확인돼야 한다.

`rank`는 전체 위험 수(`volume`), 구분한 혼합 위험 수(`contrasts`), 가장 큰 조합 밖의 위험 수(`transfer`), 주체 수(`actors`), 원래 입력 조합 수(`diversity`) 중 우선할 기준이다. 회차별로 하나만 선택한다. 확인에 실패해도 같은 회차를 다시 사용하지 않는다. `rounds`는 최대 네 회다. 비어 있으면 요약만 반환한다.

- `rounds[].options`가 0이면 시도할 수 있는 조건이 없었다. `different_selection`과 `different_rule`은 직전 개정과 같은 출발점에 첫 학습법과 이번 관찰을 썼을 때 선택과 오류 확인 결과가 바뀌는지를 보여 준다.
- `confirmation`에서 별도 시기의 최종 확인 결과를 본다. 각 `matched`는 정탐, 오탐, 미확인 건수다. 이 단계에서는 기각만 가능하다. 마지막 확인에서도 정탐을 추가하고 정상 근거와 신규 오탐·미확인 0을 충족한 조건만 여섯 번째 형식의 `policy`로 나온다. 외부 모델 호출은 없다.
- `policy`가 있으면 그 객체만 `v6.json`으로 저장한다. 독립된 새 기록에 대해 각 비교안의 검토표를 따로 판정하고 비교한다.

```sh
immunity review-schedule verify.jsonl --hourly \
  --feedback verify.review --warning-feedback verify.warning \
  --corroborate v6.json --candidate-feedback verify.v6 \
  --baseline-corroborate v4.json --baseline-candidate-feedback verify.v4
```

`corroboration.conflicts`는 새 조건별로 오탐을 줄일 때의 손실을 집계한다. 오탐을 모두 제외할 수 있는 미사용 항목 한 개를 추가한다고 가정하고, 다른 규칙도 잡는 정탐(`shared_incident`)을 제외한 실제 손실 수(`lost`)를 보여 준다. `overlapping_normal`이면 다른 규칙도 같은 오탐을 내므로 그 조건만 좁혀서는 제거할 수 없다. 미확인이 남은 조건에는 대안을 표시하지 않는다. `retrospective_only`는 사후 진단이다. 그 결과를 사용해 다음 조건을 만들면 해당 기록은 새 평가에서 제외한다.

운영 규칙은 바뀌지 않는다. 실제 배포 전에는 독립된 평가 기록에서 경보 손실과 최초 경보 지연, 정상 사례와 미확인을 다시 확인하고 담당자 승인을 받는다.

## 오탐으로 기각한 조건의 일부만 복구하기

`di.refinement-study.v1`은 이미 판정한 정상 사례에 잘못 경보한 조건에서 다시 쓸 수 있는 부분을 찾는다. 승인 전 실험에 한정한다. 기존 v4 방어를 바꾸지 않으며 모델 호출도 수행하지 않는다.

1. 기준은 `--parent`에 지정한 v4 조건이다. 추가하려다 기각한 v6의 조건 하나를 계획의 `rejected`에 넣는다. 기존 경보가 이미 잡은 사건은 수정 대상에서 제외한다.
2. 과거 검토 결과와 시각을 같은 v4 검토표에 연결한다. `records`의 마지막 숫자는 채택 확인에 쓸 기록 수다. 앞의 숫자는 매 회차에 새로 추가할 기록 수다. 각 기간에 1~16개씩, 학습은 최대 네 회다. 기간끼리 시각이 겹치거나 입력·근거가 중복되면 거절한다.
3. 다음은 한 기간에 기록 하나씩을 사용하는 두 회차의 예시다. 계산식은 입력 벡터의 정수만 사용하는 제한 계산기에서 평가한다. 아래 수식은 사용법을 설명하는 예시다.

```json
{
  "format":"di.refinement-study.v1",
  "rejected":{"drop":255,"detail":[61],"context":3,"value":0},
  "records":[1,1,1],
  "rounds":[
    {"observations":[1,6,13,33,42,45],"width":2,"minimum":2,
     "rank":"def rank(counts):\n return [counts[0]]"},
    {"observations":[1,5,33,35,43,60],"width":3,"minimum":2,
     "rank":"def rank(counts):\n return [min(1000000, counts[0]+4*counts[1]+2*counts[7])]"}
  ]
}
```

```sh
immunity learn-corroboration --parent v4.json --plan repair.json \
  --history first.jsonl first.review first.warning first.candidate \
  --history next.jsonl next.review next.warning next.candidate \
  --history check.jsonl check.review check.warning check.candidate
```

`observations`는 기각 조건에서 사용하지 않은 관찰 번호 여섯 개를 중복 없이 오름차순으로 지정한다. `width`는 동시에 일치해야 할 관찰 수의 상한 1~3이다. `minimum`은 같은 기간에 새로 포함해야 할 서로 다른 주체 수의 최솟값 2~8이다. 확인된 원안 오탐이 없으면 수정하지 않는다. 정상이나 미확인에 한 번이라도 닿은 추가 조건은 학습에서 제외한다. 직전까지 추가한 조건이 새로 들어온 정상 또는 미확인과 겹치면 그 조건은 제거한다.

`rank`는 [제한된 프로그램](../src/dynamic_immunity/immune/program.py) 형식의 ASCII 800자 이하 함수다. 매 계산의 한도는 900단계다. 0~1,000,000의 정수 하나를 담은 목록을 반환한다. 최고점이 같으면 짧은 조건을 먼저 쓰고 항목 번호와 일치 값을 오름차순으로 비교한다.

| 위치 | `counts`가 나타내는 값 |
|---|---|
| 0~2 | 새로 포함한 정탐 수, 그중 전체 관찰로 구분된 혼합 위험 수, 한 기간에서 가장 많은 주체 수 |
| 3~5 | 해당 기록 수, 해당 기간 수, 가장 최근 기간의 적중 수 |
| 6~8 | 가장 많은 기간을 제외한 정탐 수, 0을 포함한 최약 기간의 정탐 수, 조건에 쓴 항목 수 |
| 9~11 | 한 항목만 다른 정상·미확인의 서로 다른 조합 수, 정탐의 고유 전체 관찰 조합 수, 중복 정탐 수 |

`rounds[].ranking`에서 서로 다른 점수 수와 최고점 동점 수(`top_ties`), 한도 도달 건수(`at_limit`)를 함께 확인한다. `indistinguishable`은 전체 관찰이 정상·미확인과 같은 위험 수다. `retained`는 누적 학습 자료에서 복구한 건수다. `different`는 현재 관찰을 그대로 두고 직전 부모에 첫 학습법으로 계산했을 때 실제 조건이 달랐는지를 표시한다.

`confirmation`의 `matched`는 새로 잡은 위험, 정상, 미확인 수다. 원안 범위에 정상 근거가 있고 새 정탐이 있으면서 오탐·미확인이 없는 조건만 남긴다. 탈락한 조건을 같은 확인 기록에서 다시 고를 수 없다. 결과의 `policy`가 비어 있으면 적용할 후보가 없다. 값이 있으면 그 객체만 v7 비교안으로 저장해 새 평가 자료의 별도 판정과 비교한다.

```sh
immunity review-schedule verify.jsonl --hourly \
  --feedback verify.review --warning-feedback verify.warning \
  --corroborate v7.json --candidate-feedback verify.v7 \
  --baseline-corroborate v4.json --baseline-candidate-feedback verify.v4
```

같은 자료를 다른 버전의 후보 검토표로 채점하지 않는다. `--show-references`를 붙이면 어떤 추가 조건이 경보했는지 `repair`로 볼 수 있다. `corroboration.conflicts`의 사후 수정 비용은 실제 복구 수에 합산하지 않는다. 원안의 정탐 손실과 기존 방어의 정탐 손실도 별도로 계산한다. 운영 적용은 독립 검증과 담당자 승인 뒤에만 가능하다.

### 점수와 실제 경보 변화를 구분하기

같은 `learn-corroboration` 명령에서 계획 형식을 `di.refinement-study.v2`로 지정하면 정수 가중치를 사용한다. 원래 v1 계획과 v7 비교안 형식은 그대로다. 아래는 두 기간에 학습하고 세 번째 기간에 확인하는 입력 예시다.

```json
{
  "format": "di.refinement-study.v2",
  "rejected": {"drop": 255, "detail": [61], "context": 3, "value": 0},
  "records": [1, 1, 1],
  "rounds": [
    {"observations": [1, 6, 13, 33, 42, 45], "width": 3, "minimum": 2,
     "weights": [1, 10, 1, 10, 40, 0, 2, 1, -20, -200, 0, -100]},
    {"observations": [1, 5, 33, 35, 43, 60], "width": 3, "minimum": 2,
     "weights": [3, 2, 1, 5, 20, 0, 4, 4, -10, -200, 2, -100]}
  ]
}
```

위 표 순서의 12개 통계에 각각 가중치를 곱해 더한다. 각 계수는 −100,000부터 100,000까지의 정수이며 하나 이상은 양수여야 한다. 음수 점수와 100만이 넘는 점수도 그대로 비교한다. v2에는 계산식 문자열을 넣을 수 없다. 확인 단계에 도착하기 전까지 새로 드러난 정상이나 미확인에 닿은 조건은 매번 제거한다.

- `rounds[].ranking.top_ties`는 최고점인 조건 수다. `outcomes`는 이들이 **실제로 다른 사례를 추가하는 경우의 수**다. `different`가 참이어도 `training_change`의 변화가 모두 0이면 학습 기록에서 잡은 대상은 같다.
- `same_parent`는 같은 세대 직전의 조건에 첫 학습법과 현재 학습법을 각각 적용한 결과다. 확인 자료에서 `draft`는 제안 그대로, `confirmed`는 거부된 조건을 뺀 뒤의 차이다. `gained`와 `lost`는 두 방식 중 한쪽만 경보한 위험·정상·미확인 수를 그 순서로 담는다.
- `confirmation_reach`는 기각 원안에 들어온 확인 사례를 분석한다. `available`은 대상 수, `upper_bound`는 허용한 조건을 모두 동원할 때의 상한, `selected`는 실제 남은 조건의 결과다. 각각 `hits`는 위험 수, `mixed`는 그중 기존 관찰로 정상과 같았던 위험 수다. `candidates`는 후보 수, `admissible`은 단독으로 확인을 통과하는 후보 수다.
- 상한을 구할 때 앞에서 잡은 위험을 빼지 않고 가능한 조건을 열거한 뒤, 누적 반례와 겹치는 조건을 지운다. 확인에 필요한 정상이 있고 각 조건이 개별적으로 통과할 때만 그 합집합에서 사건을 한 번씩 센다. 세대별 한 개 제한을 무시하므로 실제로 달성하지 못할 수 있다. 이 계산은 확인 완료 후 집계만 반환하고 제안이나 정책을 바꾸지 않는다.

확인 상한도 낮으면 과거 사례에서 어떤 관찰이 부족한지 살핀다. 상한과 실제 선택 사이의 차이만으로 순위 변경의 효과를 단정할 수 없다. 확인 기록을 보고 다시 선택하지 말고, 별도 평가와 담당자 승인을 유지한다. [공개 기록에서 확인한 한계](hyperagents.ko.md#순위를-다시-정하면-혼합-위험을-더-찾는가)

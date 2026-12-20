# 네트워크 방어는 다른 환경에서도 좋아졌을까

**새로운 자료 네 종류에서는 운영에 채택할 만큼 좋아지지 않았다.** 여섯 세대의 AI가 추가로 찾아낸 공격 표시 구간은 1개였다. 정상 구간의 경보는 792개 늘었다. 운영 정책은 바꾸지 않았다.

[이전 캠퍼스 연구](network-review.ko.md) · [시험 전 기준](https://github.com/dkssudgo112/dynamic-immunity/commit/27de504) · [고정한 계산식](https://github.com/dkssudgo112/dynamic-immunity/commit/2262dfe) · [재현 절차와 출처](../benchmarks/external/CONTEXT.md) · [전체 결과](../benchmarks/results/network-transfer)

## 무엇을 다르게 측정했나

장비 한 대에서 문제가 한 시간 계속되면 5분 단위로 12번 발견할 수 있다. 12번을 다 찾더라도 다른 장비의 첫 사건을 놓칠 수 있다. 이번에는 같은 출발지에 대해 첫 탐지까지 걸린 시간과 단 한 번도 탐지하지 못한 출발지 수도 함께 측정했다.

```mermaid
flowchart TB
    A["종료된 통신 기록"] --> B["출발지별 5분 집계"]
    B --> F["기존 분류기 · 이전 AI 계산식 · 통신량"]
    B --> C["직전 30분의 행동 요약"]
    C --> D["해당 출발지의 평소 행동과 비교"]
    C --> E["자기 자신을 제외한 다른 출발지와 비교"]
    D --> H["새 AI 계산식"]
    E --> H
    F --> G["방법별 판정 저장"]
    H --> G
    G --> R["정탐 · 오탐 · 놓친 구간 · 첫 탐지"]
    J["나중에 받은 담당자 판정"] --> R
    G --> T["다음 파일의 시간 맥락 복원"]
    T --> C
```

출발지는 네트워크 기록의 출발지 주소를 가명으로 바꾼 값이다. 한 사람이 여러 주소를 쓰거나 여러 장비가 하나의 주소를 공유할 수 있다. 공격 표시가 있는 통신이 들어 있다는 사실만으로 그 출발지 장비가 감염됐다고 단정할 수 없다.

한 출발지에서 5분 동안 종료된 통신 중 하나라도 공격 표시가 있으면 그 구간을 양성으로 셌다. 정상 통신만 있으면 음성이다. 경보를 내기 전 30분의 기록만 비교에 쓰며 현재 구간의 통신은 구간이 끝나야 평가할 수 있다. 판정 시점에 자료 제공자의 정답은 사용하지 않는다.

## 여섯 세대가 배운 것

이전 시험의 결과를 확인한 CTU-13 전체를 이번 개발 자료로 사용했다. 이전 결합 방식의 판정을 유지한 채 Claude Opus 5.5가 여섯 차례에 걸쳐 계산식 12개를 작성했다. 원문이나 주소는 보내지 않았다. 모델에는 놓친 출발지와 사건 시작 구간, 정상 사례의 요약 통계와 이전 계산식을 전달했다. 5세대 제안은 개발 점수를 높이지 못해 채택하지 않았다.

| 개발 자료 | 파일별로 찾은 출발지 합계 | 초기에 찾은 출발지 | 사건 시작 구간 탐지 | 미확인 경보 |
|---|---:|---:|---:|---:|
| 이전 결합 | 26 / 35 | 4 / 35 | 2 / 83 | 866 |
| 1세대 | 27 | 5 | 3 | 879 |
| 2세대 | 28 | 6 | 4 | 906 |
| 3세대 | 28 | 6 | 6 | 949 |
| 4~5세대 | 28 | 6 | 7 | 980 |
| 6세대 | 32 | 25 | 37 | 1,036 |

파일별 출발지의 첫 양성 구간과 그 다음 두 구간 안에서 양성 구간에 실제로 경보를 낸 경우를 초기 탐지로 센다. 같은 출발지의 이전 양성 구간과 6구간을 초과하는 차이가 나면 새 사건으로 센다. 예를 들어 앞선 양성 구간이 10번이면 16번은 같은 사건, 17번은 새 사건이다. 정답이 드문 구간에서는 이 계산이 달라질 수 있다.

## 처음 평가한 공개 자료 네 종류

[퀸즐랜드대 NetFlow V3](https://staff.itee.uq.edu.au/marius/NIDS_datasets/) 통신 66,935,021건을 출발지와 시간으로 묶어 995,950개 구간을 평가했다. 이 중 공격 표시 구간은 10,081개이며 정상만 있는 구간은 985,869개다. 네 자료는 같은 형식으로 변환된 연구용 벤치마크다. 서로 다른 기업 네 곳의 운영 검증으로 해석할 수 없다.

| 자료 | 공격 표시 | 정탐 변화 | 정상 구간 | 오탐 변화 | 6세대가 초기에 찾은 출발지 |
|---|---:|---:|---:|---:|---:|
| UNSW-NB15 | 676 | 0 → 0 | 4,904 | 0 → 0 | 0 / 4 |
| CICIDS2018 | 5,717 | 189 → 190 | 950,198 | 80 → 836 | 8 / 1,158 |
| ToN-IoT | 2,405 | 1,231 → 1,231 | 29,077 | 331 → 367 | 7 / 26 |
| BoT-IoT | 1,283 | 230 → 230 | 1,690 | 0 → 0 | 0 / 8 |
| 합계 | 10,081 | 1,650 → 1,651 | 985,869 | 411 → 1,203 | 15 / 1,196 |

기존 결합 방식과 6세대를 비교했다. 초기에 찾은 출발지는 14개에서 15개로 늘었다. 나중에라도 찾은 출발지는 36개에서 37개로 늘었다. 1,159개는 한 번도 찾지 못했다. 총 검토 구간은 2,061개에서 2,854개로, 한 시간씩 묶어도 검토 카드는 331개에서 1,106개로 늘었다.

양성 구간 중 6,085개에는 정상과 공격 표시 통신이 섞였다. 정탐 1,651개 중 1,208개가 이런 구간이다. 그 안의 어떤 통신 때문에 경보가 울렸는지는 이 지표로 확인할 수 없다. 반복 통신도 유지했다. 주소 쌍, 시각, 전송량 등 평가에 쓰는 열을 기준으로 같은 행이 2,498,526건 반복됐다. 따라서 각각의 구간이 통계적으로 독립인 사례라고 가정하지 않는다.

[합격 기준](../benchmarks/results/network-transfer/assessment.json)은 충족하지 못했다. 새로운 사건의 첫 구간 탐지가 증가한 세대는 한 번뿐이었고, 두 비교군보다 초기 탐지가 좋아진 자료도 하나뿐이었다. 추가 오탐률과 검토량의 상한은 넘지 않았지만 새로 고른 793건 중 792건이 오탐이었다. 이 때문에 **추가 방식은 비교용으로만 제공한다.**

## 담당자가 하루 뒤에 판정한다면

결과를 본 뒤 같은 자료를 다시 사용한 사후 분석이다. 8시간마다 기존 경보에서 최대 10건, 경보가 없는 구간에서 최대 10건을 뽑았다. 총 911건에 대해 실제 담당자의 답을 받는 대신, 구간이 끝나고 24시간이 지나면 자료의 정답을 알 수 있다고 가정했다. 최근 7일 동안 같은 조건에서 정상 판정이 하나라도 있었으면 그 조건으로 추가 경보를 내지 않았다.

- 이전에 문제가 확인된 출발지를 참조하면 정탐이 828건, 오탐이 340건 늘었다. 초기 탐지 수는 늘지 않았다.
- 비슷한 통신 양상이 서로 다른 두 출발지 이상에서 확인된 경우만 참조하면 정탐이 22건 늘고 새 오탐은 없었다. 새 출발지를 일찍 찾는 효과는 없었다.

실제 사람이 정확히 판정할 수 있는지, 그 검토 부담을 감당할 수 있는지, 새 자료에서도 같은 결과가 나올지는 아직 검증하지 못했다. 이 시뮬레이션의 정답을 제품에 저장하거나 현장 점수에 적용하지 않았다.

## 현장에서 장기 측정하기

[이전 입력 예시](network-review.ko.md#현장에서-직접-비교하기)와 같은 가명 처리 JSONL 파일을 사용한다. 한 조직과 동일한 가명 체계를 한 폴더에 유지한다. 입력은 종료 시각 기준으로 정렬하고 **같은 5분 구간을 두 파일로 나누지 않는다.** 새로 들어올 데이터와 분석 결과 폴더는 분리한다.

```sh
immunity flow-review first.jsonl --timeline
immunity flow-review first.jsonl --journal ./private-flow
immunity flow-review second.jsonl --journal ./private-flow
immunity flow-review --journal ./private-flow --review-sample 20
immunity flow-review --journal ./private-flow --labels adjudications.jsonl
immunity flow-review --journal ./private-flow
```

- `--timeline`은 파일 하나를 메모리에서 비교한다. `--journal`은 다음 실행에서 맥락과 기존 판정을 복원한다. 폴더가 없으면 만들고, 기존 폴더는 별도 전용 폴더만 사용한다. POSIX에서는 소유자 전용 권한이 필요하다.
- `--review-sample`은 판정되지 않은 구간 중에서 경보 여부와 무관하게 최대 200개를 뽑는다. 표본에는 가명과 구간 번호만 표시한다. `--show-references`는 경보가 있는 구간만 최대 200개 표시하며 두 옵션은 동시에 사용할 수 없다.
- 한 건의 판정은 `window`, `source`, `verdict`로 지정한다. 이미 확정한 것과 같은 판정을 다시 보내도 중복 집계되지 않는다. 다른 판정, 없는 구간, 이전 구간의 재입력은 해당 작업 전체를 거부한다. 잘못 확정한 판정을 바꾸려면 보존한 원본과 올바른 판정으로 새 전용 폴더에서 재생한다. 기존 점수는 소급해 바뀌지 않는다.
- 최근 6개 구간의 관찰값과 상대 장비 가명을 저장한다. 판정과 출발지 가명은 **마지막으로 가져온 구간부터 90일**까지 유지한다. 새 자료를 가져오지 않으면 벽시계에 맞춰 자동 삭제되지 않는다. 새로운 계산식으로 교체하면 기존 기록과 합치지 않도록 버전을 확인한다. 저장소 자체의 암호화와 접근 통제는 운영자가 관리해야 한다.
- 파일당 통신 1천만 건, 기록 폴더당 출발지·구간 조합 100만 건, 최근 상대 관계 100만 개, 한 구간의 통계 항목 200만 개까지 허용한다. 동일한 통신 요약은 선택 필드 `copies`에 양의 정수 반복 횟수를 넣을 수 있다. 횟수만큼 입력 한도와 통계에 반영한다. 일반 비교 명령에는 이 확장이 적용되지 않는다.
- `combined`는 이전 결합 방식, `peer_control`은 단순한 비교식 추가, `timeline`은 추가 6세대가 만든 방식이다. `median_delay_seconds_among_hits`는 발견한 출발지만 놓고 본 첫 양성 구간 종료부터 첫 정탐 구간 종료까지의 중앙값이다. 놓친 출발지 수와 함께 읽어야 한다. `empty_or_missing`은 비어 있거나 수집이 누락된 구간 수다.
- 실제 조직의 `fp`와 `fn`은 정답이 있는 구간에서만 계산한다. 사람이 일부만 검토하면 최초로 발견된 양성 구간과 실제 사건의 시작 시각은 다를 수 있다. 이 명령은 외부 API를 부르거나 네트워크를 차단하지 않는다.

## 한 연결에 내린 검토 결과를 다시 사용하는 방법

[연결별 검증 결과](hyperagents.ko.md#한-구간에-있던-다른-연결의-위험을-학습하지-않도록-바꾸기) · [판독 코드](../src/dynamic_immunity/control/flow_evidence.py)

`flow-review --event-review`는 한 조직의 종료된 연결 요약을 로컬에서 다시 읽는다. 모델 호출과 외부 송신, 정책 변경이 없다. [기존 입력 형식](network-review.ko.md#현장에서-직접-비교하기)의 한 줄 한 연결 파일을 종료 시각의 오름차순으로 둔다. 같은 시각의 순서를 보존하고, 모든 5분 구간이 끝난 파일을 사용한다. 이 모드에서는 묶음의 복제 수, 시간별 대기열, 장기 저널을 사용하지 않는다.

```sh
immunity flow-review closed.jsonl --event-review --show-references
```

각 발신지에서 최근 120초에 먼저 완료된 연결이 12개 이상인 첫 연결을 5분 구간마다 하나씩 찾는다. 같은 초에 끝난 연결은 서로를 과거 기록에 넣지 않는다. 한 구간에 발신지가 여러 개여도 검토 자리는 전체의 첫 연결 한 건이다. 같은 초에 후보가 여럿이면 파일 순서를 따른다. 이 자리는 이전 방어가 포착해도 그대로 사용한다.

`references`에는 검토 대상의 1부터 시작하는 파일 줄 번호, 완료 시각, 구간 번호와 `ticket`이 나온다. 최대 200건이다. `references_truncated`가 참이면 `--show-references --event-after N`으로 마지막 줄 번호 N 다음부터 조회한다. 첫 명령의 결과는 조직 내부에서만 사용한다.

해당 줄의 연결 자체를 검토한 뒤 `events.jsonl`에 다음 필드로 한 줄씩 기록한다.

| 필드 | 입력 |
|---|---|
| `ticket` | 출력에서 복사한 검토표의 지문. 줄 번호와 가명 처리한 연결의 전체 측정값에 연결된다. |
| `reviewed_at` | 검토가 완료된 유닉스 초 정수. 구간 마감 이후부터 현재까지 허용한다. |
| `verdict` | `incident` 또는 `normal`. 원인 불명이면 기록을 생략한다. |

```sh
immunity flow-review closed.jsonl --event-review --event-feedback events.jsonl
immunity flow-review closed.jsonl --event-review --event-feedback events.jsonl --labels windows.jsonl
```

- 원래 파일과 함께 반복 실행한다. 지문이 일치하지 않거나, 같은 검토를 두 번 넣거나, 마감 전이나 미래 시각을 지정하면 거부한다. 지문은 검토자의 신원을 인증하지 않는다. 검토 원본과 작성 권한은 조직이 관리해야 한다.
- 구간 단위 판정은 기존 `--labels`로 입력해 평가에만 사용한다. 구간에 위험이 있어도 특정 연결이 정상이면 그 연결의 검토를 정상으로 유지한다. `counts.mixed`가 이런 검토의 수다.
- `additions`의 `time`은 시간 조건만, `confirmed`는 같은 형태의 앞선 위험 검토가 있고 정상 검토가 없을 때, `candidate`는 여기에 명시적으로 넘긴 연구용 조건까지 합친 결과다. 기존 결합 방어가 이미 잡은 구간은 이 추가분에서 뺀다. `incident`, `normal`, `unknown`은 연결별 검토 결과고, `window_`로 시작하는 값은 구간 판정이다. 현재 연결의 판정은 같은 시각의 경보에 쓰이지 않는다.
- `--event-policy policy.json`은 신뢰할 수 있는 로컬 연구용 조건 목록만 받는다. 예를 들어 저장소 루트에서 아래처럼 실험에 사용한 고정 학습법의 조건을 별도 파일로 꺼낼 수 있다. 최대 네 개의 산술식과 학습한 정수값만 제한된 해석기로 계산한다. 이 비교를 실행해도 정책을 설치하거나 승인하지 않는다.

```sh
python3 -c 'import json, pathlib; print(json.dumps(json.loads(pathlib.Path("benchmarks/results/event-review.json").read_text(encoding="utf-8"))["policies"]["fixed"]))' > policy.json
immunity flow-review closed.jsonl --event-review --event-feedback events.jsonl --event-policy policy.json
```

비교에서 같은 형태는 발신지 가명, 전송 유형, 목적 서비스 가명, 패킷 수의 비트 길이, 응답 여부가 같은 경우다. 이는 연결의 정답과 다를 수 있다. 검토 지연과 14일 이력 한도, 발신지·전송 유형당 최근 64개 검토를 적용한다. 통계에서 전체 기간의 미검토 연결을 정상으로 세지 않는다. 운영 도입에는 독립 검증과 담당자 승인이 별도로 필요하다.

## 여러 기록으로 배우고 놓친 경보를 따로 검토하는 방법

[검증 결과](hyperagents.ko.md#근거가-부족한-제안과-실제로-오탐한-제안-구분하기) · [학습 명령](../src/dynamic_immunity/control/flow_learning.py) · [근거 계산](../src/dynamic_immunity/immune/transfer_support.py)

### 검토한 연결에서 배우기

한 조직에서 수집한 독립적인 과거 기록과 각 기록의 일반 검토표를 준비한다. 앞 절의 `--event-review --show-references`로 받은 표를 사용한다. 같은 파일을 여러 번 쓰거나 같은 사건을 여러 녹화본으로 반복하면 근거가 과장된다. 명령은 같은 완료 초·발신지·전송 유형·형태가 반복되는 검토를 거부한다. 가명을 바꿔 중복한 자료까지 판별할 수 없으므로 기록의 독립성과 출처는 따로 확인한다.

프로그램 파일은 1~4단계의 JSON 배열이다. 각 단계에 1~6개의 관찰식과 순위식 하나를 넣는다. 아래 예시는 현재 커밋의 [공개 연구 기록](../benchmarks/results/support-study.json)으로 같은 제안과 개정 순위를 구성한다. 신뢰한 파일만 사용한다.

```sh
python3 - <<'PY' > programs.json
from pathlib import Path
import json
trial = json.loads(Path("benchmarks/results/support-study.json").read_text(encoding="utf-8"))["trial"]
rounds = []
for step in trial["steps"]:
    order = step["decisions"]["revised"]["pool"]
    rounds.append(dict(signals=[step["offers"][k] for k in order], rank=step["ranks"]["revised"]))
print(json.dumps(rounds))
PY
immunity flow-learn --programs programs.json \
  --history earlier-a.jsonl decisions-a.jsonl \
  --history earlier-b.jsonl decisions-b.jsonl > comparison.json
```

- 이 명령은 네트워크 연결, 모델 호출, 운영 정책 변경 없이 로컬에서 동작한다. 2~32개 기록과 합계 8,192건 이하의 검토를 받는다. 연결 기록 안의 마지막 관측보다 먼저 끝난 판정만 학습에 쓴다. 기존 결합 방어의 적중은 제외한다. 두 기록 이상에서 남은 사례가 있고 전체에 정상과 위험이 모두 있어야 한다.
- `rounds[].chosen`은 0부터 시작하는 제안 번호다. 선택을 보류하면 `null`이다. `reports[].values`에는 기록을 하나씩 제외하고 다시 학습한 결과가 담긴다. `false_without_capture`가 양수면 기존에 없던 정상 경보가 발견된 제안이므로 순위와 관계없이 거부한다.
- `short_sources`, `short_records`, `short_both`는 기록을 제외하면 사라지는 추가 정탐을 각각 발신지 부족, 기록 부족, 양쪽 부족으로 나눈다. `near_normal`은 다른 기록의 위험 발신지 한 쌍이 더 있으면 조건을 충족할 정상 사례다. 이 항목 자체는 오탐에 포함하지 않는다.
- `increment.supported_without_prior`는 선택된 식에서 이미 포착한 사례를 근거에서 제외해도 같은 기준을 충족하는 추가 정탐 수다. `cells_needing_prior`는 기존 사례가 있어야 근거를 충족하는 값의 개수다. 이 설명은 선택 후 계산하므로 원래의 판정과 순위를 바꾸지 않는다.

### 새로운 기록에서만 추가분 검토하기

`proposal`은 로컬 비교용 조건 목록이다. 다음 명령은 이전 기록과 분리한 평가 파일에서 실행한다. 원래 검토표는 기존 방식대로 확보한다. 아래 명령에서 `later-decisions.jsonl`은 그 일반 검토 결과다.

```sh
python3 -c 'import json,sys; print(json.dumps(json.load(sys.stdin)["proposal"]))' < comparison.json > proposal.json
immunity flow-review later.jsonl --event-review --event-policy proposal.json \
  --event-feedback later-decisions.jsonl --audit-additions --show-references
```

일반 검토 대상에 들지 않은 추가 경보가 `references`에 나온다. `basis`가 `history`면 같은 형태의 과거 위험을 재사용했고, `proposal`이면 새 식이 잡은 사례다. 앞 절과 같은 방식으로 마지막 줄 번호 다음부터 200건씩 조회할 수 있다. 검토자가 각 연결을 별도로 확인해 `ticket`, `reviewed_at`, `verdict`를 따로 저장한다. 미확인은 생략한다.

```sh
immunity flow-review later.jsonl --event-review --event-policy proposal.json \
  --event-feedback later-decisions.jsonl --audit-additions --audit-feedback audit.jsonl
```

일반 검토 대상에 든 추가 경보는 원래 판정을 유지한다. `audit`은 새 식의 추가분, `history_audit`은 과거 위험을 재사용한 추가분이다. `selected`와 `outside`는 일반 검토 대상에 포함된 건수와 밖에 있던 건수다. `normal_alert`는 정상 경보가 확인된 상태다. `unreviewed`면 미확인이 남아 있다. `no_new_alerts`면 해당 종류의 추가 경보가 없다. `independent_validation_required`도 승인 상태가 아니다.

추가 검토표는 제안 지문·근거 종류·연결에 묶인다. 다른 제안이나 일반 검토표에 섞으면 거부한다. 추가 검토 결과는 `additions`의 기존 수치, 후속 이력, 학습에 전달하지 않는다. 기존 시간 조건이 애초에 놓친 사건은 이 검토로 드러나지 않는다. 실험 결과에는 별도 검토량을 보고하고, 현장 변경 전에는 독립 평가와 담당자 승인을 거친다.

## 새 경보를 미탐 사례만으로 학습하고 이후 기록에서 확인하기

[근거를 바꾼 비교](hyperagents.ko.md#기존-방어가-놓친-사례만으로-새-경보를-학습할-수-있는가) · [학습 코드](../src/dynamic_immunity/immune/incremental_support.py) · [후속 기록 검사](../src/dynamic_immunity/control/flow_learning.py)

앞 절의 `flow-learn`에 `--independent-gains`를 지정하면 **새 식이 적용될 값마다 기존 방어가 놓친 위험으로만 근거를 센다.** 과거 판정과 이전에 채택한 식이 이미 잡은 위험은 계속 경보한다. 기존 경보와 겹친 정상 사례는 계속 거부 근거로 쓴다. 옵션을 생략하면 기존의 학습 방식을 재현한다. 두 방식 모두 운영 정책을 바꾸지 않는다.

이 절의 비교에 쓰인 고정 방식의 프로그램을 준비하려면 해당 커밋에서 다음과 같이 실행한다. 3세대는 입력 검증에 실패해 세 방식이 모두 보류했으므로 선택할 식이 있는 단계만 읽는다. 같은 자료와 제안으로 개정 방식을 실행할 때는 `side`를 `"revised"`로 지정한다.

```sh
python3 - <<'PY' > programs.json
import json
from pathlib import Path
trial = json.loads(Path("benchmarks/results/incremental-study.json").read_text(encoding="utf-8"))["trial"]
side = "fixed"
rounds = []
for step in trial["steps"]:
    if step["accepted"]:
        keys = step["decisions"][side]["pool"]
        rounds.append(dict(signals=[step["offers"][k] for k in keys], rank=step["ranks"][side]))
print(json.dumps(rounds))
PY
immunity flow-learn --programs programs.json --independent-gains \
  --history first.jsonl first-decisions.jsonl \
  --history second.jsonl second-decisions.jsonl \
  --check-later later.jsonl later-decisions.jsonl later-windows.jsonl
```

일반 검토표는 `flow-review --event-review --show-references`로 지정한 연결을 검토한 기록이다. 후속 파일의 세 인자는 시간순 연결, 일반 검토표, [발신지 구간 판정](network-review.ko.md#현장에서-직접-비교하기) 순이다. 구간 판정에는 알려진 결과만 넣는다. 일반 검토 기록이 없으면 빈 일반 검토표를 사용한다. 구간 판정은 최소 한 건 필요하다.

- `--check-later`는 선택 사항이며 64개까지 반복할 수 있다. 모든 후속 기록은 가장 늦은 학습 관측이 들어 있던 5분 구간이 끝난 다음부터 시작해야 한다. 후속 기록마다 이력을 새로 시작한다. 같은 파일과 중복된 검토 대상을 거부한다. 독립적으로 수집했고 중복이나 가명 변경이 없는지 담당자가 확인한다.
- 후속 자료는 학습과 순위 선택이 끝난 다음에만 읽는다. 후속 파일 안에서 먼저 도착한 일반 검토 결과만 해당 기록의 나중 연결에 전달한다. `--audit-feedback` 결과를 일반 검토로 섞지 않는다. 구간이 위험이어도 발동 연결이 미검토라면 정탐으로 세지 않는다.
- `rounds[].reports[].values`의 `prior_dependent_gain`과 `prior_dependent_cells`는 과거 근거에 의존해 빠진 추가 정탐과 관찰값의 수다. `one_source_short`는 정상 사례와 충돌하지 않고 독립된 기록·발신지 쌍이 둘뿐인 값에 해당하는 미탐 수다. `minimum_sources`는 채택할 수 있는 값 중 가장 적은 발신지 쌍 수이며 값이 없으면 0이다. 근거 하나가 부족한 사례와 이전 방식에 의존한 사례는 겹칠 수 있다.
- `later.totals.counts`에서 `missed_incident_windows`는 기존 결합 방어가 놓친 위험 구간 수다. `missed_outside_trigger`는 시간 조건을 만족하는 연결이 없어 학습기가 볼 수 없던 수이며, `missed_with_trigger`는 발동 기회가 있던 수다. 원래 일반 검토에서 실제 위험으로 판정한 연결은 `reviewed_incidents`로 구분한다. `later.recordings`는 입력 순서를 따른다.
- `later.totals.history`는 과거 위험 재사용, `later.totals.proposal`은 새 식에서 온 경보다. 각각 확인한 위험·정상·미검토 수를 보여 준다. 과거 위험으로 이미 잡은 정탐을 새 식의 이득으로 다시 세지 않는다.

| 후속 상태 | 해석 |
|---|---|
| `normal_alert` | 추가 경보에서 정상 판정이 확인됐다. |
| `unreviewed` | 실제 연결을 확인하지 못한 추가 경보가 있다. |
| `no_incident_opportunity` | 놓친 위험 구간에서 발동할 기회가 확인되지 않았다. 미확인 구간 수도 확인한다. |
| `no_confirmed_gain` | 새 식이 더 잡은 위험 연결을 확인하지 못했다. |
| `independent_validation_required` | 추가 정탐이 있어도 별도 독립 평가와 승인이 필요하다. |

위에서 아래로 먼저 해당하는 상태를 표시한다. 상태가 좋아도 미검토 연결과 다른 기록에서의 정탐 손실이 없는지 점검해야 한다. 운영 변경과 승인은 이 명령에서 수행하지 않는다.

## 기존 시간 조건이 놓친 검토 기회 확인하기

[검토 시점과 대상 비교](review-schedule.ko.md)는 `flow-review --event-review`의 기존 일반 검토를 기준으로 유지하면서 같은 5분 구간 내 다른 연결을 검토하면 무엇을 놓치는지 측정한다. `--flows --compare original --burst-budget`으로 원래 검토 횟수에 맞춘다. 기존 일반 검토표는 기준 판정으로만 읽는다. 새 검토를 기존 경보의 학습 자료에 자동으로 섞지 않는다.

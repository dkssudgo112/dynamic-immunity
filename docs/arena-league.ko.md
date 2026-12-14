# 아레나에서 우리 방어기의 약점을 찾는 방법

[실행 코드](../src/dynamic_immunity/immune/arena_league.py) · [설치본 복제](../src/dynamic_immunity/immune/arena_twin.py) · [측정 결과](../benchmarks/results/arena-league.json) · [기존 아레나](arena.md)

운영자가 먼저 볼 숫자는 **원본과 복제본의 판정 차이**다. 차이가 있거나 입력을 읽지 못했다면 해당 실행의 훈련 결과를 저장하지 않는다. 그다음 담당자가 등록한 차단·정상 사례에서 놓친 업무와 새로 막힌 업무를 따로 확인한다. 합성 시험에서 찾은 약점은 방어 학습기가 어떤 조건에서 실패하는지 설명한다. 운영 서비스의 취약점으로 집계하지 않는다.

```mermaid
flowchart TB
  subgraph local["설치본 안에서만 처리"]
    direction LR
    S["현재 규칙 · 학습기<br/>승인한 웹·에이전트 모델"] --> C["메모리에 판정 엔진 복제"]
    L["담당자 예시 · 최근 기록"] --> P{"같은 입력에<br/>같은 판정인가?"}
    S --> P
    C --> P
    P -->|불일치| F["저장 보류"]
    P -->|일치| W["복제본에만 후보 규칙 적용<br/>미탐 · 새 오차단 · 기존 탐지 손실"]
  end
  subgraph sim["가상의 문서 승인 업무"]
    direction LR
    R["로컬 레드팀<br/>선택한 AI 최대 3개"] --> G["새 조건 조합<br/>중복과 잘못된 제안 제거"]
    G --> J["설치된 학습기로 두 번 재현"]
    J --> M["미해결 과제와 실험 기록"]
    M --> R
    M --> B["증거 순서 학습"]
    B --> T["기존 사례 재시험 · 새 문제 검증<br/>후보 고정 후 최종 시험"]
  end
  S -->|학습기| J
  T -->|검증할 훈련 방법| W
  W -->|통과| D["훈련 상태 보관"]
  D -->|합성 훈련 사례만| A["기존 AI 연구 경로<br/>learn · revise 작성"]
  A --> H["독립 평가 및 과거 판정 재검사"]
  H -->|학습기 검증| S
  H -.-> O["운영 변경은 별도 근거와<br/>기존 검증·사람의 승인 절차"]
```

## 실행

```sh
immunity arena --surface league --seed 1
immunity arena --surface league --replica-only --json
immunity arena --surface league --remember --generations 8 --seed 2
immunity arena --surface league --league-last --json
immunity arena --surface league --remember --red-models 2 --seed 3
immunity evolve --invent
```

1. 첫 명령은 현재 홈의 규칙으로 시험한다. DB가 없으면 메모리에 빈 저장소를 만든다. 별도 홈을 지정하려면 `immunity --home 경로 arena ...`를 사용한다.
2. `--replica-only`는 초기화한 홈에서 학습이나 모델 호출 없이 현재 정책과 복제본을 대조한다. 이전 DB에 수집 기록이나 운영 결과 테이블이 없으면 해당 항목을 미확인으로 표시한다. 학습기 철회 이력이 없는 구버전에서도 정책 비교는 실행할 수 있다.
3. `--remember`는 이전 훈련부터 이어서 실행한다. 한 번에 1~16라운드, 기본 8라운드다. `--league-last`는 최근에 저장한 보고서만 읽는다.
4. `--red-models 2`는 서로 다른 `research` 프로필 두 개에 같은 합성 자료를 보내 각자 과제를 설계하게 한다. `--red-models`는 1~3개를 지원한다. 프로필이 부족하면 이유를 표시한다. 마지막 명령은 방어 학습기와 다음 연구 방법을 작성하는 기존 연구 작업이다. 두 명령 모두 모델 비용이 발생할 수 있다.
5. 기본 설정에서 Defender는 하루 한 번 기존 서버 아레나와 함께 6라운드를 진행한다. 학습·전략 탐색·작성된 학습기 사용과 진화 타이머가 활성화되어야 한다. `learning.arena_red_models`의 기본값은 0이다. 이를 1~3으로 설정하면 예약 훈련에도 모델을 쓴다. 프로필이나 예산이 부족한 날에는 로컬 훈련을 진행한다. `learning.research_calls_per_day`와 [게이트웨이](ai-gateway.ko.md)의 권한·비용 제한을 함께 적용한다.

## 무엇을 복제하는가

| 보고서 경로 | 확인할 수 있는 범위 |
|---|---|
| `target.system` | 호스트 OS와 커널, CPU 아키텍처, Python 버전, 관찰·차단 모드, 작업자와 제어 계층의 최근 상태, 24시간 내 수집 성공 여부, 저장된 자산 점검 결과, 7일간 출처별 운영 결과 |
| `target.snapshot` | 현재 Python 엔진에 로드된 정책의 해시, 규칙 수, 관찰 중인 규칙 수, 승인된 웹·에이전트 모델 사용 여부 |
| `target.groups.built_in` | 프로젝트에 포함된 기본 회귀 검사. 외부 연결이나 도구 실행 없이 이벤트 객체로 판정한다. |
| `contract_server`, `contract_agent`, `operator_normal` | 담당자가 등록한 업무의 기대 결과와 비교한다. 관찰 모드에서는 규칙상 예상 판정이다. 사람에게 확인을 요구하는 결정도 개입으로 센다. |
| `recent_parity_only` | 24시간 내 저장된 최근 이벤트 최대 64건을 다시 읽는다. 원본과 복제본에 같은 정제된 입력을 준다. 과거 차단을 공격 정답으로 간주하지 않는다. |
| `target.shadow` | 후보 규칙을 복제본에 적용한 뒤 추가 탐지, 기존 탐지 손실, 새 정상 업무 중단을 건별로 비교한다. 담당자 사례가 없으면 `no_contracts`로 표시한다. |

현재 활성·관찰 규칙, 승인한 탐지 모델, 유인 경로, 도구 승인 상태 등을 메모리에 분리한다. 비교할 때는 두 엔진 모두 신규 사용자 상태로 시작한다. 사용자 세션 이력, 운영 DB 전체, 외부 인증 서비스, 커널, 물리 네트워크까지 동일하다고 보장할 수 없다. 기록이 없거나 오래된 상태는 미확인으로 남는다. 최근 이벤트, 고객 업무명, 호스트 정보, 운영 규칙과 비밀값은 레드팀 모델에 전달하지 않는다.

### 같은 서비스를 복제해서 확인하기

```sh
PYTHONPATH=src python scripts/field_service.py NEW_DIRECTORY --replica --interval 10 --cycles 15
```

번들로 제공하는 로컬 서비스에서만 사용할 수 있다. 빈 디렉터리에 실제 HTTP 프록시와 SQLite 기반 업무 앱을 띄운다. 각 주기마다 SQLite 백업으로 앱을 복제하고, 원래 규칙을 쓰는 프록시와 후보 규칙을 더한 프록시를 각각 루프백에서 실행한다. 원래 앱이 처리한 주문·원장 업무를 같은 입력으로 비교한다. 정상 응답의 집계값도 검사한다. 응답이 불명확하거나 원본과 다르면 추가 탐지에 포함하지 않는다. 결과는 해당 디렉터리의 `health.json` 중 `replica`에 남는다.

한 번의 15주기 실행에서 원본과 복제본은 105건 모두 일치했다. 원본의 규칙이 관찰을 마치기 전 놓친 28건을 후보 복제본이 막았고, 기존 탐지 손실과 새 오차단은 모두 0건이었다. 이 차이에는 관찰 대기 시간이 포함된다. 시간이 달라지면 측정값도 달라진다. 실제 운영의 관찰 기간을 단축하거나 규칙을 활성화하지 않는다.

## ARTEX 소스에서 확인한 설계

[BaaRai의 ARTEX](https://github.com/BaaRai/ARTEX/tree/fcfeb8a83e0d7b925c7d6d27c9a99d9b799e5848)를 기준으로 설계를 비교하고 Python으로 별도 구현했다. 외부 실행기나 침투 도구를 설치하지 않는다.

| 확인한 소스 | 이 프로젝트에서 선택한 방식 |
|---|---|
| [탐색 노드와 근거 연결](https://github.com/BaaRai/ARTEX/blob/fcfeb8a83e0d7b925c7d6d27c9a99d9b799e5848/db/exploration.go#L96) · [이전 작업 참조](https://github.com/BaaRai/ARTEX/blob/fcfeb8a83e0d7b925c7d6d27c9a99d9b799e5848/db/exploration_sources.go#L164) | 조건과 재현용 시드가 있는 과제를 부모 ID로 연결한다. 실험 기록에는 과제 ID, 함께 다시 푼 문제, 비교한 두 가중치, 측정 근거와 결과가 남는다. |
| [미해결 목표 우선](https://github.com/BaaRai/ARTEX/blob/fcfeb8a83e0d7b925c7d6d27c9a99d9b799e5848/db/planner_focus.go#L14) · [진행 검증](https://github.com/BaaRai/ARTEX/blob/fcfeb8a83e0d7b925c7d6d27c9a99d9b799e5848/agent/planner_progress.go#L212) | 놓친 과제의 조건 관계를 바꾸거나 증거 순서를 변경한다. 세 번째 라운드마다 다른 조건을 탐색한다. 기존 정답을 지키면서 새 정답을 얻어야 진전으로 기록한다. |
| [모델 배정](https://github.com/BaaRai/ARTEX/blob/fcfeb8a83e0d7b925c7d6d27c9a99d9b799e5848/server/task_llm.go#L156) · [병렬 배정 테스트](https://github.com/BaaRai/ARTEX/blob/fcfeb8a83e0d7b925c7d6d27c9a99d9b799e5848/server/task_llm_rotation_test.go#L30) · [예산](https://github.com/BaaRai/ARTEX/blob/fcfeb8a83e0d7b925c7d6d27c9a99d9b799e5848/server/engine_budget.go#L89) | 시드를 기준으로 모델 배정 순서를 순환하고 공유 조건·순서·비대칭 업무를 나눠 병렬로 검토한다. 한 작업에는 한 프로필만 쓴다. 명시적 거절을 다른 모델에 다시 보내지 않는다. |
| [중복 비교](https://github.com/BaaRai/ARTEX/blob/fcfeb8a83e0d7b925c7d6d27c9a99d9b799e5848/db/finding_dedup_pool.go#L12) · [재검증 판정](https://github.com/BaaRai/ARTEX/blob/fcfeb8a83e0d7b925c7d6d27c9a99d9b799e5848/db/finding_retests.go#L199) | 조건 번호나 분기 이름만 바꾼 모델 제안을 합친다. 독립적으로 두 번 생성한 문제에서 모두 미탐 또는 모두 오탐이 발생해야 재현으로 센다. 어느 한쪽만 실패하면 미확정으로 남긴다. |
| [검사 범위 기록](https://github.com/BaaRai/ARTEX/blob/fcfeb8a83e0d7b925c7d6d27c9a99d9b799e5848/db/coverage_ledger.go#L64) | 최근 어려운 과제와 구조가 다른 과제를 최대 8개까지 저장한다. 학습한 방법으로 각 과제를 다시 시험하고, 모델의 주장과 시뮬레이터의 측정값을 분리한다. |

## 실제로 바뀌는 것

레드팀이 만드는 가상 업무는 2~4개의 승인 조건 묶음으로 구성된다. 각 묶음은 0~15번 증거 중 2~5개를 동시에 요구한다. 각 업무에 필요한 증거 하나만 빠진 정상 사례와 여러 업무가 동시에 일어난 사례를 시뮬레이터가 만든다. 모델은 판정 기준을 수정하거나 주소·명령·실행 코드를 제출할 수 없다.

방어 측은 학습기에 증거를 제시하는 순서를 개선한다. 증거 수, 정상 예시와 한 가지 사실만 다른 경우의 수, 해당 사실을 포함하는 정상·제한 사례 수에 부여하는 가중치를 바꾼다. 이전 사례 중 하나라도 잊거나 오탐이 생기면 탈락한다. 새 검증 자료에서도 개선이 있어야 순서를 바꾼다. 최종 시험은 후보를 고정한 뒤에만 열며 다음 훈련 자료에 넣지 않는다.

[AI 연구 작업](hyperagents.ko.md)은 저장한 합성 훈련 사례를 참고해 `learn`과 `revise`를 새로 작성할 수 있다. 기존 독립 검증에 과거 아레나 문제와 새로 생성한 문제를 추가한다. 원래 도착 순서에서도 기존에 맞혔던 개별 사례를 잃지 않아야 한다. 가중치는 시뮬레이션에서만 쓴다. 운영 정책 변경에는 기존 승인 절차가 적용된다.

## 측정 결과와 한계

```sh
PYTHONPATH=src python benchmarks/arena_league.py --seeds 32 --rounds 8 --days 30
```

[벤치마크](../benchmarks/arena_league.py)는 두 방식에 같은 라운드 수와 가중치 변화 난수, 최종 시험을 배정한다. 초기 학습기는 2,043건 중 1,418건을 맞혔다. 한 시드 안에서는 조건 이름만 바꾼 과제를 한 번만 집계한다.

| 과제 선택 방식 | 두 번 재현한 실패 | 최종 제한 업무 탐지 | 정상 업무 오차단 |
|---|---:|---:|---:|
| 무작위 선택 | 41건 | 1,891 / 2,043 (92.56%) | 0 / 5,405 |
| 복합 조건 우선 및 실패에 따른 후속 실험 | 115건 | 2,008 / 2,043 (98.29%) | 0 / 5,405 |

별도의 가상 30일 실험에서는 기존 과제를 232회 다시 열고 가중치를 한 번 개선했다. 이 시험은 합성 학습 성능, 이전 과제 재사용과 망각 여부를 측정한다. 외부 벤치마크, 실제 기업 환경의 방어율, ARTEX와의 성능 비교는 별도 검증이 필요하다.

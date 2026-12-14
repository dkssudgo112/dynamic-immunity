# 다섯 연구 시스템의 하네스와 Dynamic Immunity에 적용한 설계

2026년 12월 14일에 각 저장소와 Meta HyperAgents를 다시 확인했다. [연구실 설계와 운영 방법](research-lab.ko.md)에서 병렬 가설 실험, 도구 재사용, 연구 예산 배분과 사람의 승인을 다룬다. [외부 평가](../benchmarks/external/OBSERVATIONS.md)에는 독립 시험에서 탈락한 연구도 포함한다.

2026년 12월 12일에 복제한 기본 브랜치의 소스를 기준으로 한다. 아래 링크는 해당 커밋에 고정했다. 연구 시스템의 코드를 읽고 핵심 원리를 독립적으로 구현했다. 외부 프로젝트의 에이전트나 설치 스크립트를 운영 장비에 실행하지 않았다. 실험 범위는 [방어 실험 보고서](defense-experiments.ko.md)에 따로 기록했다.

**다섯 프로젝트가 개선하는 대상이 서로 다르다.** AI Scientist v3는 한 연구를 다시 실행하고 평가할 수 있게 만든다. ShinkaEvolve는 후보 프로그램 집단을 관리한다. SwarmRSI는 어떤 가설에 어떤 구현을 붙일지, 그 선택 방법도 개선할지를 판단한다. EvoScientist는 여러 연구 실행을 거치며 경험을 선별한다. Hyra의 공개 결과 중 HyProver는 검증한 중간 결과를 다른 연구자가 다시 사용할 수 있게 만든다.

| 복제한 저장소 | 분석 기준 | 장기 상태 | 채택을 결정하는 근거 |
|---|---|---|---|
| [AI-Scientist-v3](https://github.com/SakanaAI/AI-Scientist-v3/blob/b6a5bb2f4128e011c8b87faf2f4fc7520139a66f/README.md) | `b6a5bb2` | 과제 사본, 실행별 증거와 최선 프로그램 기록 | 정확성, 점수, 평가 환경과 제출물의 일치 |
| [ShinkaEvolve](https://github.com/SakanaAI/ShinkaEvolve/blob/119b9b9cb51d02bdbc401ec265027a2a14d7a7fa/README.md) | `119b9b9` | 프로그램 DB, 계보, 하위 집단과 우수 사례 | 평가 통과 후 점수와 유사성에 따른 교체 |
| [SwarmRSI](https://github.com/EvoScientist/SwarmRSI/blob/3deb793eee1c2b7c1b844e4e32d395aaebc41fb8/README.md) | `3deb793` | 가설, 실행 프로그램, 미해결 조건, 탐색 정책 이력 | 개별 실행 결과와 정책 간 짝지은 비교 |
| [EvoScientist](https://github.com/EvoScientist/EvoScientist/blob/88ac8c4b4c7c45b82364e68520e3c96076cd0f12/README.md) | `88ac8c4` | 관찰 문서, 관계, 스킬 초안과 스냅샷 | 관찰의 근거와 재사용성, 스킬 승인 |
| [Hyra-results](https://github.com/Tencent-Hunyuan/Hyra-results/blob/c418ac717723e5d85bbfc80aa9e24d126dfe947a/README.md) | `c418ac7` | 공개 산출물, HyProver의 사실과 선행 근거 | 검증 판정과 게시 완료를 모두 확인 |

앞의 네 저장소의 루트 라이선스는 Apache 2.0이다. [Hyra 라이선스](https://github.com/Tencent-Hunyuan/Hyra-results/blob/c418ac717723e5d85bbfc80aa9e24d126dfe947a/LICENSE)는 Tencent가 작성한 자료에 Apache 2.0을 기본으로 두고 개별 예외를 둔다. 모델 가중치, 외부 데이터와 다른 저작자의 코드는 각 자료의 조건을 별도로 확인해야 한다. 이번 변경에는 외부 코드, 가중치, 데이터셋을 복사하거나 런타임 의존성으로 추가하지 않았다.

## 1. AI Scientist v3 — 실험과 채점을 분리하는 연구 실행 하네스

### 무엇이 하나의 실행을 구성하는가

`agsci run`은 [명령 분기](https://github.com/SakanaAI/AI-Scientist-v3/blob/b6a5bb2f4128e011c8b87faf2f4fc7520139a66f/src/agsci/main.py#L45)에서 [파이프라인 실행기](https://github.com/SakanaAI/AI-Scientist-v3/blob/b6a5bb2f4128e011c8b87faf2f4fc7520139a66f/src/pipeline/cli.py#L765)로 넘어간다. [설정에 정의된 순서](https://github.com/SakanaAI/AI-Scientist-v3/blob/b6a5bb2f4128e011c8b87faf2f4fc7520139a66f/src/pipeline/config.py#L60)는 과제 작성, 조사, 구성 요소를 하나씩 뺀 비교 실험, 최종 평가, 사후 분석, 논문, 검토, 수정이다. 실행마다 원하는 단계를 선택할 수 있다. [phases.py](https://github.com/SakanaAI/AI-Scientist-v3/blob/b6a5bb2f4128e011c8b87faf2f4fc7520139a66f/src/pipeline/phases.py#L283)가 단계별 명령과 실행 환경을 구성한다.

```mermaid
flowchart TD
  A["과제 계약과 기준 프로그램"] --> B["아이디어 주기"]
  B --> C["후보 프로그램과 제출물"]
  C --> D["독립 평가기"]
  D --> E{"유효하며 기존 점수를 개선했나"}
  E -->|예| F["최선 프로그램과 근거 갱신"]
  E -->|아니요| G["실패 기록과 현재 기준 유지"]
  F --> B
  G --> B
  F --> H["분리된 최종 평가와 사후 분석"]
```

[조사 루프](https://github.com/SakanaAI/AI-Scientist-v3/blob/b6a5bb2f4128e011c8b87faf2f4fc7520139a66f/src/investigation/campaign_loop.py#L115)는 전체 아이디어 주기와 각 아이디어의 생성 재시도를 구분한다. 예산을 소비한 이유를 따져보려면 아이디어 자체가 틀린 경우, 출력 형식이 잘못된 경우, 실행 환경이 실패한 경우를 구분해야 한다. 이 루프는 시도별 디렉터리와 로그를 남기고 형식 검증에 실패하면 다음 시도에 피드백을 전달한다.

### 평가 권한과 기록

- [하네스 평가기](https://github.com/SakanaAI/AI-Scientist-v3/blob/b6a5bb2f4128e011c8b87faf2f4fc7520139a66f/src/investigation/harness_eval.py#L368)는 제출 형식과 평가기를 확인한다. 격리 설정이 있으면 분리된 평가 경로로 실행하며 호스트에서 직접 평가하는 경로도 있다. 모든 실행이 동일한 수준으로 격리된다고 가정할 수 없다.
- [평가 증거](https://github.com/SakanaAI/AI-Scientist-v3/blob/b6a5bb2f4128e011c8b87faf2f4fc7520139a66f/src/investigation/evaluation_evidence.py#L89)에서는 시드의 타입과 범위, 유한한 점수, 불리언 정확성, 음수가 아닌 시간, 허용된 진단 필드를 검사한다. 평균만 보존하면 한 시드에서 무너진 이유를 복원할 수 없다.
- [기준 프로그램 복원](https://github.com/SakanaAI/AI-Scientist-v3/blob/b6a5bb2f4128e011c8b87faf2f4fc7520139a66f/src/investigation/harness_incumbent.py#L211)은 점수를 받은 실제 프로그램과 점수를 대응시킨다. [최선 후보 갱신](https://github.com/SakanaAI/AI-Scientist-v3/blob/b6a5bb2f4128e011c8b87faf2f4fc7520139a66f/src/investigation/campaign_loop.py#L594)은 정확성 검사를 통과하고 점수가 개선된 경우에만 수행한다.
- [체크포인트](https://github.com/SakanaAI/AI-Scientist-v3/blob/b6a5bb2f4128e011c8b87faf2f4fc7520139a66f/src/investigation/run_checkpoint.py#L147)와 [우승 후보가 없는 연구의 처리](https://github.com/SakanaAI/AI-Scientist-v3/blob/b6a5bb2f4128e011c8b87faf2f4fc7520139a66f/docs/no_winner_studies.md)는 실패한 연구에서도 분석할 대상을 보관한다. 후속 분석 대상으로 선정됐다는 사실만으로 개선 성공을 주장하지 않는다.

### 우리 설계

[방어 규칙 평가](../src/dynamic_immunity/immune/evolution.py)는 학습용 예시와 마지막 검사 예시를 먼저 분리한다. 선택된 한 후보만 마지막 사례를 본다. 기존 활성 규칙이 거부 예시를 전부 포괄하면 `no_gain`으로 남긴다. 입력 지문, 후보 규칙 서명, 훈련 충돌 수와 별도 시험 결과를 저장한다. 후보가 실행 코드를 제출할 수 없어 별도의 코드 실행 컨테이너가 필요하지 않다. 독립 데이터셋을 영구 봉인하는 수준은 아니며 같은 기간의 비슷한 표본에 과적합할 수 있다.

## 2. ShinkaEvolve — 탐색 기회와 우수 사례 보존을 분리하는 구조

### 실행 구조

[CLI의 실행기 구성](https://github.com/SakanaAI/ShinkaEvolve/blob/119b9b9cb51d02bdbc401ec265027a2a14d7a7fa/shinka/cli/run.py#L410)은 시작 프로그램과 평가기를 전달하고 제안 동시성, 평가 동시성, DB 작업자 수를 따로 지정한다. [비동기 실행기](https://github.com/SakanaAI/ShinkaEvolve/blob/119b9b9cb51d02bdbc401ec265027a2a14d7a7fa/shinka/core/async_runner.py#L1500)는 DB 준비 상태를 확인하고 제안 조정과 작업 감시를 동시에 진행한다. 제안 비용과 평가 비용이 다르기 때문에 한 단계가 느려도 다른 단계가 무조건 같은 속도로 묶이지 않는다.

```mermaid
flowchart LR
  A[("프로그램 DB")] --> B["하위 집단 선택"]
  B --> C["부모와 참고 사례 선택"]
  C --> D["수정 제안과 중복 검사"]
  D --> E["외부 평가 작업"]
  E --> F["성공과 실패 저장"]
  F --> A
  F --> G["우수 사례 보존과 집단 간 이동"]
  G --> C
```

### 다양성을 유지하는 네 결정

1. [집단 선택기](https://github.com/SakanaAI/ShinkaEvolve/blob/119b9b9cb51d02bdbc401ec265027a2a14d7a7fa/shinka/database/island_sampler.py#L118)의 Equal 방식은 프로그램 개수가 가장 적은 집단을 우선하고 동률이면 무작위로 고른다. 별도로 균등 무작위, 비례, 가중 선택기도 있다.
2. [부모 선택](https://github.com/SakanaAI/ShinkaEvolve/blob/119b9b9cb51d02bdbc401ec265027a2a14d7a7fa/shinka/database/parents.py#L102)은 어떤 프로그램을 수정할지 정한다. [참고 사례 선택](https://github.com/SakanaAI/ShinkaEvolve/blob/119b9b9cb51d02bdbc401ec265027a2a14d7a7fa/shinka/database/inspirations.py#L248)은 모델에 어떤 다른 사례를 보여 줄지 정한다. 둘을 분리하면 우수한 부모를 유지하면서 다른 해결 방식도 참고할 수 있다.
3. [신규성 검사](https://github.com/SakanaAI/ShinkaEvolve/blob/119b9b9cb51d02bdbc401ec265027a2a14d7a7fa/shinka/core/novelty_judge.py#L15)는 임베딩 유사성과 모델 비교를 사용할 수 있다. [우수 사례 등록](https://github.com/SakanaAI/ShinkaEvolve/blob/119b9b9cb51d02bdbc401ec265027a2a14d7a7fa/shinka/database/dbase.py#L2857)은 정확성 검사를 통과한 프로그램만 대상으로 한다. 중복 처리 방지와 DB 트랜잭션도 여기서 다룬다.
4. [Crowding 방식](https://github.com/SakanaAI/ShinkaEvolve/blob/119b9b9cb51d02bdbc401ec265027a2a14d7a7fa/shinka/database/dbase.py#L2959)은 신규 프로그램을 가장 닮은 기존 프로그램과 경쟁시킨다. 임베딩을 구할 수 없으면 점수 기반 교체로 돌아간다. [집단 간 이동](https://github.com/SakanaAI/ShinkaEvolve/blob/119b9b9cb51d02bdbc401ec265027a2a14d7a7fa/shinka/database/islands.py#L225)은 유용한 발견을 다른 집단으로 보낸다.

[실패한 제안의 기록](https://github.com/SakanaAI/ShinkaEvolve/blob/119b9b9cb51d02bdbc401ec265027a2a14d7a7fa/shinka/core/async_runner.py#L4125)과 [재개 시 진척도 복구](https://github.com/SakanaAI/ShinkaEvolve/blob/119b9b9cb51d02bdbc401ec265027a2a14d7a7fa/shinka/core/async_runner.py#L6287)를 따로 두어, 후보가 평가되기 전의 실패와 평가 점수를 혼동하지 않는다. [시스템 프롬프트 진화](https://github.com/SakanaAI/ShinkaEvolve/blob/119b9b9cb51d02bdbc401ec265027a2a14d7a7fa/shinka/core/prompt_evolver.py#L181)도 별도 구성 요소로 존재한다.

### 우리 설계

단일 조건, 조건 쌍, 세 조건, HTTP 메서드 조합에 탐색 기회를 분배했다. 코드 임베딩 대신 규칙 조건의 구조와 실제 예시별 일치 결과를 쓴다. 24번의 같은 예산에서 단순 순환은 순서대로 시도할 때보다 누락이 많았다. 따라서 먼저 정상 업무와 차이를 만드는 조건을 찾고, 나머지 슬롯에서 다른 설명을 시험한다. 운영 권한, 승인 기준, 시스템 프롬프트는 탐색 대상에서 제외했다.

## 3. SwarmRSI — 가설과 실행 프로그램을 각각 관리하는 연구 그래프

### 두 개의 후보 목록

[CLI](https://github.com/EvoScientist/SwarmRSI/blob/3deb793eee1c2b7c1b844e4e32d395aaebc41fb8/src/swarmrsi/cli.py#L13)에서 실행, 사전 검사, 상태 조회와 학습 분석을 분리한다. [실행 어댑터](https://github.com/EvoScientist/SwarmRSI/blob/3deb793eee1c2b7c1b844e4e32d395aaebc41fb8/src/swarmrsi/unified_run.py#L500)는 과제, 자산, 실행 프로필, 정책의 동일성을 확인한다. 여러 탐색 전략을 지원하며 여기서 살펴본 것은 [양방향 탐색 전략](https://github.com/EvoScientist/SwarmRSI/blob/3deb793eee1c2b7c1b844e4e32d395aaebc41fb8/src/swarmrsi/brs_strategy.py#L49)이다.

```mermaid
flowchart TD
  H["가설 목록과 미충족 조건"] --> M["유망한 가설과 구현을 연결"]
  P["실행으로 검증된 프로그램 목록"] --> M
  M --> C["기준 코드와 다른 사례의 아이디어"]
  C --> R["구현, 실행, 개별 결과 평가"]
  R -->|새 요구 사항| H
  R -->|유효한 구현| P
  R --> S["여러 작업의 경험을 모아 정책 비교"]
```

- [HypothesisFrontier](https://github.com/EvoScientist/SwarmRSI/blob/3deb793eee1c2b7c1b844e4e32d395aaebc41fb8/src/swarmrsi/brs_frontiers.py#L90)는 가설 계열별로 시험 횟수와 대기 시간을 고려해 활성 및 보류 상태를 나눈다. 구현 하나가 실패해도 가설에 다시 기회를 줄 수 있다.
- [ProgramFrontier](https://github.com/EvoScientist/SwarmRSI/blob/3deb793eee1c2b7c1b844e4e32d395aaebc41fb8/src/swarmrsi/brs_frontiers.py#L141)는 실행 점수가 유효한 프로그램에서 전체 최선, 계열별 대표, 점수 순 후보를 고른다. 세부 사례별 최고 점수도 별도로 보존한다.
- [재조합 근거](https://github.com/EvoScientist/SwarmRSI/blob/3deb793eee1c2b7c1b844e4e32d395aaebc41fb8/src/swarmrsi/brs_frontiers.py#L185)는 기준 프로그램보다 특정 사례에 강한 구현을 찾는다. [조합 제안](https://github.com/EvoScientist/SwarmRSI/blob/3deb793eee1c2b7c1b844e4e32d395aaebc41fb8/src/swarmrsi/brs_frontiers.py#L214)은 해결해야 할 제약과 겹치는 부분, 과거 실패의 출발점, 대응 비용 등을 사용해 제한된 쌍을 만든다. 모든 조합을 실행하지 않는다.
- [실패 후 재시도](https://github.com/EvoScientist/SwarmRSI/blob/3deb793eee1c2b7c1b844e4e32d395aaebc41fb8/src/swarmrsi/campaign.py#L249)는 가설을 유지한 구현 수정 경로를 둔다. 예를 들어 실행 자원이 부족했다면 자원 사용량을 바꾸고 평가 기준은 유지한다.

### 한 단계 위에서 바뀌는 것

[RSIChain](https://github.com/EvoScientist/SwarmRSI/blob/3deb793eee1c2b7c1b844e4e32d395aaebc41fb8/src/swarmrsi/rsi.py#L105)은 탐색 정책 자체도 비교한다. [compare_paired](https://github.com/EvoScientist/SwarmRSI/blob/3deb793eee1c2b7c1b844e4e32d395aaebc41fb8/src/swarmrsi/rsi.py#L35)는 현재 정책과 후보 정책을 같은 과제 및 시드에 짝지어 비교한다. 실행 ID는 서로 달라야 하며 실행 환경의 호환성 해시, 지표, 산출물 유효성이 일치해야 한다. 빠진 결과에 0점을 넣지 않는다. 평균 차이가 지정한 개선 폭을 초과해야 정책을 채택한다. 실행 간에 초기 정책이 계속 비교 기준으로 남는 문제를 줄인다.

### 우리 설계

가설은 “어떤 정상 업무를 보존하면서 어느 동작을 제한할 것인가”이다. 구현은 그 요구를 표현하는 서로 다른 규칙 조건이다. 정상 예시와의 충돌을 줄이는 조합을 만들고, 설명에 불필요해진 조건을 제거한다. 서로 무관한 두 조건 집합이 관측을 똑같이 설명하면 `ambiguous`로 보류한다. 같은 평가 자료로 검색 전략을 비교했으며, 운영 중에 채점기나 보안 권한을 자동 수정하는 기능은 도입하지 않았다.

## 4. EvoScientist — 작업이 끝난 뒤에 남길 경험을 선별하는 구조

### 실행 중 맥락과 장기 기억

[메인 그래프](https://github.com/EvoScientist/EvoScientist/blob/88ac8c4b4c7c45b82364e68520e3c96076cd0f12/EvoScientist/EvoScientist.py#L1379)와 [CLI 에이전트 구성](https://github.com/EvoScientist/EvoScientist/blob/88ac8c4b4c7c45b82364e68520e3c96076cd0f12/EvoScientist/EvoScientist.py#L1411)이 모델, 작업 공간, 하위 에이전트, 미들웨어를 조립한다. [하위 에이전트 구성](https://github.com/EvoScientist/EvoScientist/blob/88ac8c4b4c7c45b82364e68520e3c96076cd0f12/EvoScientist/EvoScientist.py#L322)에서 컨텍스트 관리와 메모리 범위를 연결한다. 계획, 연구, 코딩, 디버깅, 데이터 분석, 글쓰기 등의 역할은 YAML로 정의된다.

```mermaid
flowchart LR
  A["메인 작업과 역할별 작업"] --> B["종료 미들웨어"]
  B --> C["기억 작업자"]
  C --> D[("관찰 문서와 근거")]
  D --> E["관찰 간 관계 연결"]
  E --> F["반복되는 절차 묶음"]
  F --> G["스킬 초안과 검토"]
  G --> A
```

[종료 미들웨어](https://github.com/EvoScientist/EvoScientist/blob/88ac8c4b4c7c45b82364e68520e3c96076cd0f12/EvoScientist/middleware/memory_lifecycle.py#L79)는 마지막 메시지 ID로 같은 종료를 두 번 처리하지 않도록 한다. 작업 문맥을 만든 뒤 기억 작업자를 호출한다. 실패해도 오류를 기록하고 준비된 다른 작업을 처리한다. [스케줄러](https://github.com/EvoScientist/EvoScientist/blob/88ac8c4b4c7c45b82364e68520e3c96076cd0f12/EvoScientist/memory/scheduler.py#L147)는 활성 기억 작업자가 끝난 묶음을 가져와 프로젝트별 관찰 ID를 연결 작업에 넘긴다.

[기억 작업자](https://github.com/EvoScientist/EvoScientist/blob/88ac8c4b4c7c45b82364e68520e3c96076cd0f12/EvoScientist/memory/agents/memory_worker.py#L249)는 특정 프로젝트에서만 맞는 지식과 일반화할 수 있는 절차를 구분한다. 근거, 검색 가능한 요약, 작성량 제한을 두며 한 번의 실행에서 기록할 가치가 있는 내용이 없을 수 있다. [관찰 저장소](https://github.com/EvoScientist/EvoScientist/blob/88ac8c4b4c7c45b82364e68520e3c96076cd0f12/EvoScientist/memory/observations/store.py#L105)는 메모리 유형과 출처를 구조로 표현한다.

### 언제 경험이 재사용 가능한 도구가 되는가

[AutoSkills 후보 추출](https://github.com/EvoScientist/EvoScientist/blob/88ac8c4b4c7c45b82364e68520e3c96076cd0f12/EvoScientist/memory/autoskills/candidates.py#L154)은 관찰 관계를 정리한 뒤 연결된 묶음을 만든다. 해당 버전은 최소 관찰 3건과 그중 절차에 관한 관찰 2건을 요구한다. 관찰 ID 집합의 해시로 중복 처리를 줄인다. [승인](https://github.com/EvoScientist/EvoScientist/blob/88ac8c4b4c7c45b82364e68520e3c96076cd0f12/EvoScientist/memory/autoskills/proposals.py#L1833), [되돌리기](https://github.com/EvoScientist/EvoScientist/blob/88ac8c4b4c7c45b82364e68520e3c96076cd0f12/EvoScientist/memory/autoskills/proposals.py#L2241), [기각](https://github.com/EvoScientist/EvoScientist/blob/88ac8c4b4c7c45b82364e68520e3c96076cd0f12/EvoScientist/memory/autoskills/proposals.py#L2406)이 각각 명시돼 있다. 자동 생성한 초안과 실제 설치 상태의 차이를 추적할 수 있다.

### 우리 설계

최근 16회 실험과 최대 64개 실패 자료 지문을 보존한다. 동일 입력으로 보류, 후보 없음, 최종 검사 실패가 반복될 때 과거 사유를 반환한다. 새 자료가 들어오면 다시 평가한다. 이 저장소에는 원문 요청이나 모델 응답을 복제하지 않는다. 운영 엔진의 사건 DB와 정규화된 규칙 본문에는 원래 정책에 따른 별도 기록이 남는다. 경험 저장 비용을 제한하기 위해 자연어 관계 추론과 자동 스킬 설치를 도입하지 않았다.

## 5. Hyra — 검증한 성과를 다음 작업의 전제로 전환

### 확인 가능한 범위

[Hyra-results](https://github.com/Tencent-Hunyuan/Hyra-results/blob/c418ac717723e5d85bbfc80aa9e24d126dfe947a/README.md)는 여러 연구 결과를 공개한 공식 저장소다. Hyra 전체의 비공개 연구 조정기 구현까지 확인할 수는 없다. [AI4AI 결과](https://github.com/Tencent-Hunyuan/Hyra-results/blob/c418ac717723e5d85bbfc80aa9e24d126dfe947a/AI4AI/README.md)에는 학습 코드와 실행 로그, 반복 측정 결과, 커널별 제출물 등이 있다. 재사용 절차를 소스에서 확인하려면 공개된 [HyProver](https://github.com/Tencent-Hunyuan/Hyra-results/blob/c418ac717723e5d85bbfc80aa9e24d126dfe947a/AI4Science/hyprover/README.md)가 적합하다.

```mermaid
flowchart TD
  A["조정자와 연구 작업자"] --> B["선행 근거를 인용한 후보"]
  B --> C["프로젝트와 선행 관계 검사"]
  C --> D["독립 검증 서비스"]
  D -->|통과| E["검증 결과 게시"]
  D -->|미통과| F["보완 의견과 재검토"]
  E --> G[("공유 연구 노트")]
  G -->|다음 과제의 전제| A
  G -->|근거 철회| H["종속 결과 무효화와 과제 재개"]
```

[실행 진입점](https://github.com/Tencent-Hunyuan/Hyra-results/blob/c418ac717723e5d85bbfc80aa9e24d126dfe947a/AI4Science/hyprover/bin/hyprover)은 조정 모듈을 호출한다. [운영 설명](https://github.com/Tencent-Hunyuan/Hyra-results/blob/c418ac717723e5d85bbfc80aa9e24d126dfe947a/AI4Science/hyprover/docs/operating-guide.md#L67)에 따르면 사실을 다시 인용하려면 검증 통과, 게시 완료, 유효한 사실 ID가 모두 필요하다.

[검증 후 게시](https://github.com/Tencent-Hunyuan/Hyra-results/blob/c418ac717723e5d85bbfc80aa9e24d126dfe947a/AI4Science/hyprover/hyprover/verify/publication.py#L44)는 문제 ID, 작성자, 명제와 증명 본문, 선행 사실, 중복 및 내용 기반 식별자를 확인한다. [판정 조건](https://github.com/Tencent-Hunyuan/Hyra-results/blob/c418ac717723e5d85bbfc80aa9e24d126dfe947a/AI4Science/hyprover/hyprover/verify/publication.py#L11)은 정답 문자열뿐 아니라 검증 보고서, 미해결 오류와 누락 여부까지 확인한다. 이 검증은 에이전트의 검토 절차이며 모든 증명에 형식 검증기가 적용된다는 의미는 없다.

[저장소 게시](https://github.com/Tencent-Hunyuan/Hyra-results/blob/c418ac717723e5d85bbfc80aa9e24d126dfe947a/AI4Science/hyprover/hyprover/core/knowledge.py#L488)는 기존 사실의 상태와 동일성을 다시 검사한다. [철회](https://github.com/Tencent-Hunyuan/Hyra-results/blob/c418ac717723e5d85bbfc80aa9e24d126dfe947a/AI4Science/hyprover/hyprover/core/knowledge.py#L564)는 후손까지 추적해 관련 노트를 무효화하고 해당 명제로 해결했다고 판단하던 과제를 다시 연다. 연구에 실패한 경우와 명제가 거짓임이 확인된 경우도 구분한다.

### 우리 설계

규칙 검증과 생명주기 등록을 통과한 후보에서 조건 구조의 해시와 규칙 ID를 저장한다. 다른 경로에 같은 구조가 있으면 해당 경로의 값을 이용해 다시 시험한다. 참고한 규칙 ID를 `parent`로 남기며, 기각되거나 만료된 부모는 이후 탐색에 사용하지 않는다. 이미 독립적으로 재검증된 자식 규칙을 부모와 함께 일괄 삭제하지 않는다. 전체 의존 그래프를 전제하는 수학 증명과 환경별로 독립 평가하는 방어 규칙의 차이 때문이다.

## 6. 어떻게 결합했는가

후속 업데이트에서는 [탐색 전략 자체를 비교하는 하네스](strategy-search.ko.md)를 추가했다. 업무 유형별로 짧은 성공 조합을 기억해 재조합하고, 같은 문제에서 현재 전략보다 나은 최종 후보를 별도로 검증한다. 새 조합이 훈련 단계의 실패를 다시 풀 수 있어도 이미 실패한 최종 시험은 같은 자료로 다시 열지 않는다.

| 원본에서 배운 원칙 | 적용한 위치 | 확인할 수 있는 결과 |
|---|---|---|
| 평가 기준을 후보에서 분리 | [evolution.evaluate](../src/dynamic_immunity/immune/evolution.py), [검증 절차](../src/dynamic_immunity/immune/lifecycle.py) | 훈련, 별도 시험, 기존 정책 대비 추가 일치, 관찰 |
| 탐색 다양성과 보존 | [후보 생성과 순환](../src/dynamic_immunity/immune/evolution.py) | 조건 수별 후보와 메서드 조합을 한정된 예산 안에서 비교 |
| 가설과 구현 재조합 | [탐색과 검증](../src/dynamic_immunity/immune/research.py) | 미해결 업무 유형, 전문 조합, 부모 정보, 동일 입력 비교와 채택 근거 |
| 실패도 기억 | [주기 작업](../src/dynamic_immunity/defender/loop.py) | 같은 실패 반복 회피, 입력이 바뀌면 재검토 |
| 검증된 구조를 재사용 | [실험 이력 검사](../tests/test_evolution.py) | 부모 규칙 추적, 값 재사용 금지, 기각한 부모 제외 |
| 승인한 산출물만 실행 | [업데이트 처리](../src/dynamic_immunity/ops/update.py) | 권고를 명령으로 해석하지 않고 승인한 작업을 한 번만 시도 |

**남은 한계**는 연구 결과가 적용될 환경을 대표하는지다. 관찰 기간만으로는 사용 빈도가 낮은 업무의 안전성을 보장할 수 없다. 운영자가 반드시 유지해야 할 업무를 등록하고, 같은 업무에서 조건 하나만 바뀐 사례를 함께 제공하는 것이 중요하다. 세대별 성적을 비교할 때는 평가기 버전과 시드까지 고정해야 한다.

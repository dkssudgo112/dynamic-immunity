# 자동 방어를 뒷받침하는 근거

[English](research-evidence.md) · [연결하기](cli.ko.md#protect) · [가상 패치](virtual-patching.ko.md) · [검증 코드](../tests/test_virtual_groups.py)

**고객이 확인할 질문은 연결한 업무에서 어떤 위험을 더 막고 정상 업무를 얼마나 보존했는가이다.** 현장 효과를 평가할 때는 기존 제품이 이미 막은 사건, 새로 막은 사건, 기존 보호의 손실, 정상 차단, 미확인 건수와 지연을 따로 센다.

## 제품에 적용한 원리

[GenWebSec의 묶음 검증](https://arxiv.org/html/2612.04641v1)은 새 규칙이 이미 보호되는 사례를 반복해서 다루는 문제를 줄였다. 이 원리를 웹 외에도 적용하되 한 서비스의 한 작업에서 함께 관측된 값만 사용한다.

- [연결](../src/dynamic_immunity/ops/protect.py) 시 로컬 판정기와 허용된 백그라운드 작업자를 함께 실행한다. 첫 실제 판정과 모델 사용 기록을 따로 확인할 수 있다.
- [후보 구성](../src/dynamic_immunity/immune/virtual_rules.py) 시 기존 단일 조건으로 분리할 수 없는 위험을 최대 8가지 조건으로 묶는다. 이미 배정한 학습 사례는 다시 쓰지 않는다. 등록한 AI는 필드 이름과 집계를 보고 후보 번호 하나를 고른다. 모델이 임의 조건을 쓰거나 승인할 수 없다.
- [검증과 회수](../src/dynamic_immunity/ops/virtual_patch.py) 단계에서 별도 사례로 각 조건이 단독으로 보호한 수를 다시 센다. 하나라도 근거가 부족하면 전체를 보류한다. 관리자 승인 이후 시범 적용하고 상태와 오탐을 감시한다. 작동 중인 가상 패치는 추가 거부만 할 수 있다.

## 직접 확인한 범위

| 확인한 경로 | 관측한 결과 | 해석의 한계 |
|---|---|---|
| [실제 연결 검사](../tests/test_protect.py) | 로컬 HTTP 원본에 정상 요청만 도착했다. 인증 리스너의 상태 확인과 모의 판정은 첫 판정에 포함되지 않았다. | 고객의 실제 라우팅과 우회 경로는 각 배포에서 확인해야 한다. |
| [서로 다른 두 위험](../tests/test_virtual_groups.py) | 단일 조건으로 두 위험과 정상 업무를 분리할 수 없는 예제에서 승인 뒤 두 종류를 모두 제한했다. 웹·도구·MCP·SQLite 및 클라우드 작업용 검사 함수를 사용했다. | 클라우드 사업자 연결 시험은 포함하지 않았다. |
| 소스 검토가 있는 웹, Claude Sonnet 4.6 | 한 번 호출해 경로·인자·메서드를 선택했다. 별도 합성 사례에서 위험 4/4, 정상 차단 0/2였다. | 승인 대기에서 종료했다. |
| 소스 없는 MCP, GPT-5.5 | 한 번 호출해 서버·도구·출처를 선택했다. 별도 합성 사례에서 위험 4/4, 정상 차단 0/2였다. | 승인 대기에서 종료했다. |

두 모델은 서로 다른 문제를 풀었다. 두 실습에서 로컬 방식으로도 같은 합성 사례를 구분할 수 있다. 학습과 검증의 사건·주체 ID는 다르지만 예제의 필드 값은 의도적으로 반복된다. **이 결과로 모델 간 순위, AI 우위, 낯선 환경의 오탐률을 추정할 수 없다.** [자동 감시 실습](watch.ko.md)은 외부 모델 없이 재현할 수 있다.

[기존 SR-BH 오프라인 결과](hyperagents.ko.md#실제-모델과-두-시간-구간의-비교)에서도 기준이 중요했다. DI만 썼을 때 추가 정탐은 36→170→915건, DI와 Coraza·CRS 병행 시 2→4→4건이었다. 이 구간의 신규 오탐은 0건이었다. 최종 개정안은 병행 기준 119건을 추가했으나 오탐 3건, 고정안은 275건에 오탐 9건으로 모두 기각했다. AI가 계속 더 잘 학습한다는 주장은 아직 입증되지 않았다.

## 참고 논문과 적용 범위

아래 수치는 각 논문의 결과다. arXiv는 검토한 원고 버전을 표시했다. 연결한 논문의 과제와 자료는 서로 다르다.

| 원문과 위치 | 저자들이 확인한 내용 | 설계·평가에 주는 근거 |
|---|---|---|
| [GenWebSec](https://arxiv.org/html/2612.04641v1) · Vahid Babaey & Arun Ravindran · arXiv:2612.04641v1 · §5.2, §5.4 · Tables 6, 9–10 | 동일 자료를 한 건씩 다룰 때 페이지별 규칙 수 중앙값은 93.5~297개, 묶어서 다룰 때는 1~3개였다. 구조별 묶음과 무작위 묶음의 규칙 수 차이 중앙값은 0개였다(p=0.50). | 이미 보호한 사례를 빼고 각 조건의 고유 기여를 다시 센다. 복잡한 군집화와 공격 생성은 도입하지 않았다. |
| [Achieving Interpretable DL-based Web Attack Detection through Malicious Payload Localization](https://www.ndss-symposium.org/wp-content/uploads/2026-s1029-paper.pdf#page=12) · Peiyang Li et al. · NDSS 2026 · Table VI, FPAD | WebSpotter로 Coraza·CRS 규칙을 보완한 FPAD 평가에서 재현율은 74.2%에서 93.4%로, 정밀도는 99.9%에서 99.6%로 바뀌었다. 본문과 표의 값이 0.1%p 달라 표를 따랐다. | [기존 도구와의 중복](gaps.ko.md)을 제거하고 추가 정탐과 추가 오탐을 같이 보고한다. |
| [You Cannot Escape Me](https://www.usenix.org/system/files/usenixsecurity24-uetz.pdf#page=11) · Rafael Uetz et al. · USENIX Security 2024 · §6.1, Fig. 3 | AMIDES는 수작업으로 구성한 SIEM 미탐 512건에서 358건을 탐지했다. 평가한 기업 정상 기록 74,431,740건에서 추가 오경보가 없었다. | 강한 비LLM 대조군의 필요성을 보여준다. 512건은 고객 침해 사고 건수가 아니다. |
| [FoRGe](https://people.eecs.berkeley.edu/~daw/papers/forge-isc26.pdf#page=10) · Aidan Wen et al. · 2026 · Table 4, Luna | 설명이 주어진 과거 Splunk 로그에서 같은 모델을 쓴 FoRGe와 Codex CLI의 평균 정탐률은 각각 89.23%, 70.14%, 오탐률은 0.184%, 7.635%였다. | 피드백 절차가 영향을 줄 수 있다. 실험실 로그에서 나온 차이를 기업망에 그대로 적용할 수 없다. |
| [REFINE](https://arxiv.org/html/2609.32516v1) · Huimin Chen et al. · arXiv:2609.32516v1 · Tables 1–4 | 앞선 자료에서 재현율 1.0을 요구했지만 나중 시점에는 네 시나리오 중 하나가 0.807로 떨어졌다. | 적용 뒤에도 [시범 적용과 상태 검사](virtual-patching.ko.md)를 유지한다. 기존 경보를 자동으로 닫지 않는다. |
| [Evolution of Log-Based Detection Rules in Public Repositories](https://arxiv.org/html/2605.05383v5) · Minjun Long & David Evans · arXiv:2605.05383v5 · §VII | Sigma와 Splunk의 규칙 이력 6,859개에서 탐지 범위와 오탐을 조정하면서 변경 방향이 바뀌는 현상이 관찰됐다. | 실패 이력을 다음 제안에 반영한다. 저장소 이력으로 현장 탐지율을 추정할 수 없다. |
| [From Texts to Rules](https://www.usenix.org/conference/usenixsecurity26/presentation/cai) · Yongxin Cai et al. · USENIX Security 2026 · SIGMERGE | 중간 표현으로 위협 보고서를 구조화했다. 새 규칙 네 개가 Sigma 저장소에 채택됐다. | AI가 고르는 선택지의 필드를 한정한다. 채택 수는 방어 효과와 별개다. |
| [Context Contamination in LLM Analysis of Network Security Logs](https://www.usenix.org/conference/usenixsecurity26/presentation/karanjai) · Rabimba Karanjai et al. · USENIX Security 2026 · LogInject-1.0 | 로그 분석에서 입력 필터·프롬프트 보호·출력 검사를 병행해도 연구 조건에서 잔여 위험이 8.4%였다. | [권고 감시](watch.ko.md)에서 수집한 자유 서술을 가상 패치 선택 모델에 보내지 않는다. 독립된 검증과 사람의 권한을 분리한다. |
| [Can Agentic Code Review Catch Vulnerabilities Before They Are Merged?](https://arxiv.org/html/2610.33509v2) · Yihan Yang et al. · arXiv:2610.33509v2 · direct review | 직접 리뷰에서 놓친 사례의 약 68%는 원인이 있는 파일에 지적을 남겼으나 판정자가 원인 설명을 인정하지 않았다. | [소스 검토](adapt.ko.md)와 배포물·실행 근거를 구분한다. 소스 없는 환경에서 정적 분석을 했다고 표시하지 않는다. |
| [Beyond Endpoint Performance](https://arxiv.org/html/2609.24663v1) · Hongqiang Lin et al. · arXiv:2609.24663v1 · Table 5 | 일반 에이전트의 변경 선택에서 보호 장치를 적용하자 해로운 반영은 12.4%에서 6.2%로 줄고 놓친 개선은 0%에서 16.5%로 늘었다. | 제안 불가·독립 검사 기각·관리자 거절을 구분한다. 보안 제품의 차단율로 환산하지 않는다. |
| [Recursive self-improvement of AI research agents](https://arxiv.org/html/2609.26457v1) · Dhruv Srikanth et al. · arXiv:2609.26457v1 · AIDE² | 연구 에이전트가 갱신한 절차를 선택에 쓰지 않은 네 벤치마크에서 평가했다. | 새 환경으로의 전이를 평가하는 참고 사례다. 보안 분야의 검증은 별도로 필요하다. |
| [RSI-Compass](https://arxiv.org/html/2612.18769v1) · Lucian Gu et al. · arXiv:2612.18769v1 · §2.3 | 일반화와 그다음 개선 능력을 구분한다. v0.1의 Tier 2 평가는 진행 중이다. | [장기 목표](../GOAL.md)에 따라 학습 절차의 우위는 같은 출발점과 예산에서 따로 검증한다. |
| [Learn then Test](https://arxiv.org/pdf/2110.01052) · Anastasios N. Angelopoulos et al. · arXiv:2110.01052v5 · §2 | 사전 정의한 후보들의 위험을 다중 검정으로 통제하는 방법을 제시한다. | 후보 선택과 검증 자료를 분리한다. 현재 제품은 이 통계 검정의 보장을 주장하지 않는다. |

GenWebSec의 외부 애플리케이션에서도 조건별 차이가 있었다. SQL 주입 차단율은 적응형 94.9%, 고정형 89.4%였고 차이의 95% 신뢰구간은 −2.1~+15.5%p였다. XSS는 각각 97.6%와 97.7%였다. 같은 절차 안에서 반복해 측정한 2,420/2,421건과 외부 전이 결과를 구분해야 한다. [원문 §5.4와 표 9·10](https://arxiv.org/html/2612.04641v1)

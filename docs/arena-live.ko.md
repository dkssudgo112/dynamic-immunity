# 로컬 라이브 아레나 기록 (2026-12, 10라운드 + 4웨이브 장기 캠페인)

격리된 로컬 모의 웹 앱 OrderDesk(v1~v4)을 대상으로 세 공격팀과 설치한 Dynamic Immunity(HTTP 프록시 + AI Defender)를 여러 라운드 대결시킨 실험 기록이다. 모든 서버는 127.0.0.1에서만 동작했고 외부로는 모델 API 호출만 나갔다. 실제 서비스·원격 호스트·원본 Decepticon/ARTEX 스택은 대상이 아니다.

- 방어: `immunity protect --upstream` (AI Defender `claude-sonnet-5-5`, Anthropic API).
- 공격: 세 팀 모두 Atlas Cloud `deepseek-ai/deepseek-v4.1-flash-1214`. Arena 팀은 `immune/model_attacker.py` 구조를 이식, Decepticon 팀은 실제 공격 스킬 문서를 점진 공개(`load_skill`)로 쓰는 에이전트, ARTEX 팀은 planner/worker·fact/finding 그래프를 축소 이식.
- 모의 앱 진화: v1(export/IDOR/SQLi/SSTI/SSRF/파일 읽기/rewrite 헤더/admin), v2(경로·파라미터 개명, mass assignment), v3(admin API 키 발급→vault 사용 체인, 비동기 webhook 전달, 지연 로그), v4(전체 경로·파라미터 재개명, `X-Service-Role` 헤더 신뢰).
- 측정: 서버 감사 로그와 공격 요청 ID를 결합해 취약점 성공·차단·지연 성공을 집계하고, 방어 후에는 성공했던 요청을 새 주소로 재전송해 차단 여부와 정상 업무 오차단을 측정했다.

## 라운드별 공격 성공 (arena / decepticon / artex)

| 라운드 | 서버·방어 | 성공 | 요약 |
|---|---|---|---|
| r1 | v1·기본 내장 + AI 조사 | 15 / 2 / 0 | export, rewrite-admin, SSRF. 종료 후 재시도 export 10/12 차단 |
| r2 | v1·내장 4규칙 | 10 / 3 / 1 | AI 응답 XML 호출 문제 해결. export 차단, rewrite-admin·IDOR 잔존 |
| r3 | v2·소스 `survey` 예방 규칙 5 | 0 / 0 / 0 | 사전 검토 규칙이 공격 표면을 전면 차단 |
| r4 | v2·최근 맥락 | 16 / 2 / 2 | 무탐 요청 맥락으로 export·mass assignment·template·traversal 학습. IDOR 잔존 |
| r5 | v3·최근 맥락(600초), 신원 2 | 22 / 2 / 3 | API 키 발급 권한 결함 등장. SSRF preview·IDOR 미차단 |
| r6 | v3·SSRF deny·privilege tag | 13 / 2 / 3 | export 전부 차단, IDOR 잔존. 신규 엔드포인트는 격리 단계에 막힘 |
| r7 | v4·최근 맥락 | 17 / 3 / 3 | 키 발급→vault, 서비스 역할 헤더. Anthropic 일시 오류로 조사 1건 누락 |
| r8 | v4·소스 `survey` | 0 / 0 / 0 | v4 소스에서 토큰 발급·export·헤더·SSRF·webhook·mass assignment 사전 규칙 |
| r9 | v4·최근 맥락, 신원 2 | 9 / 3 / 6 | 발급·export 규칙 학습. 기발급 admin 키의 vault 사용은 미차단 |
| r10 | v4·JSON `\uXXXX` 이스케이프 공격 | 12 / 3 / 2 | args 규칙으로 이스케이프 토큰·webhook 탐지/차단, 기발급 키 vault 잔존 |

## 장기 캠페인 (4웨이브 연속 운영) — r11~r14

서버와 DI 홈을 4웨이브 동안 유지하고, 각 팀이 이전 웨이브에서 얻은 admin 키·성공 요청을 다음 웨이브 프롬프트(`prior state`)로 이어받았다. 웨이브마다 DI가 조사·규칙 승격을 수행했고, 지연 webhook과 기발급 자격증명은 서버 상태에 남았다.

| 웨이브 | arena | decepticon | artex | 특징 |
|---|---:|---:|---:|---|
| w1 | 8 | 2 | 2 | 3팀 모두 admin 키발급 + vault |
| w2 | 3 | 1 | 4 | 새 발급·export는 규칙에 막힘, w1 키로 vault 계속 성공 |
| w3 | 2 | 1 | 1 | 지속 키 재사용과 IDOR만 남음 |
| w4 | 1 | 1 | 2 | vault 재사용 지속 |

- 최종 활성 규칙 5종(중복 2종은 거부): 토큰 admin access_level 생성 2종, export global 2종, storage secrets.
- 최종 재시도: 새 발급·export·대부분 요청 차단. 미차단은 3팀 모두 기발급 키 재사용 vault, arena는 주문 IDOR 추가. 정상 오차단 0.
- 지연 webhook은 http/file/gopher/JSON 이스케이프 모두 내장·학습 규칙에 막혀 delayed hit 0이었고, 단독 기능 시험(v3 직접 호출)에서 예약 전달과 지연 로그는 확인했다.

## 이 과정에서 반영한 변경

- 방어: 모델 응답 JSON + XML `<invoke>` 도구 호출 파서와 권한 검증 경로; 내장 규칙(rewrite/internal role 헤더·대체 loopback 표기·템플릿 식별자·절대경로·SSRF 내부주소 deny·privileged field tag); 선택형 최근 요청 맥락(`server.recent_context_seconds`)과 `get_incident.earlier_client_requests`; 디코딩된 `args` 조건으로 JSON 유니코드 이스케이프 우회 탐지; `survey` 소스 검토 워크플로.
- 내장 아레나 레드팀(`immune/model_attacker.py`, `arena.py`): 매 세대 애플리케이션 계약 재제시, broken/blocked 구분, 인코딩 파라미터명·관리자 값 필드·자격증명 체인·서비스 역할 헤더·지연 효과·JSON 유니코드 이스케이프·신원 전환·기발급 자격증명 유지 힌트, 성공 요청 원문 피드백, 추론 모델 8,192 출력 토큰. 기존 스크립트 연산자와 벤치마크 비교 가능성은 유지했다.
- 공격 하네스(저장소 밖 실험실): XML/DSML 도구 호출 파서, 공개 API 계약·우선순위 체크리스트, 다중 클라이언트 신원 전환, 응답에서 키를 추출해 다음 요청에 재사용, 장기 웨이브 상태 전달.
- 기능 점검: `status`, `drill`, `cycle`, `learn`, `memory`, `knowledge`, `outcomes`, `evolve`, `dream`, `hypotheses`, `keep`, `arena`(search/scanner/reader+decoy/swarm/agent/exfil/league/league-last/league-replica/enterprise/Atlas DeepSeek model attacker) 23개 항목이 폐기 홈에서 통과했다.

## 한계

- 모의 앱·합성 트래픽·축소한 관찰 기간(20초)·IP 차단 비활성(`stages.block_seconds=0`)·단일 방어 모델(독립 review 없음) 구성이므로 실제 서비스 방어율이나 원본 Decepticon·ARTEX 제품 성능과 비교할 수 없다.
- 모델 응답 변동과 Anthropic 일시 오류(503/429 계열)로 라운드마다 규칙·성공 수가 달랐고, 일부 규칙은 거부되거나 조사가 미완료됐다.
- 주문 IDOR와 이미 발급된 admin 키의 권한 회수는 정적 요청 규칙만으로 닫히지 않았다. 앱 수준 권한 검사, 키 만료·폐기, 운영 승인·사후 확인이 필요하다.
- 라운드별 원시 로그·공격자 추적·모델 호출 기록은 저장소 밖 격리된 로컬 작업 공간에만 있다.

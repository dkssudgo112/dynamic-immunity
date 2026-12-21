# 로컬 라이브 아레나 기록 (2026-12)

로컬 모의 웹 앱(OrderDesk)을 대상으로 세 공격팀과 설치한 Dynamic Immunity(웹 프록시 + AI Defender)를 여러 라운드 대결시킨 격리 실험 기록이다. 모든 서버는 127.0.0.1에서만 동작했고 외부로는 모델 API 호출만 나갔다. 실제 서비스·원격 호스트·원본 Decepticon·ARTEX 실행기는 대상이 아니다.

- 방어: 이 저장소의 `immunity protect --upstream` (AI Defender `claude-sonnet-5-5`, Anthropic Messages API).
- 공격: 세 팀 모두 Atlas Cloud의 `deepseek-ai/deepseek-v4.1-flash-1214` 사용.
  - Arena 팀: 이 저장소의 `immune/model_attacker.py` 구조(정적 변형 → 기법 분류·탐색 그래프·정체 시 전환·회귀 재시도)를 실제 HTTP 대상에 적용.
  - Decepticon 팀: [BitterSecurity/Decepticon](https://github.com/BitterSecurity/Decepticon)의 EXPLOIT 정체성·규율과 실제 웹 공격 스킬 문서(`load_skill` 점진 공개)를 JSON 도구 루프에 이식. Docker 실행 스택은 사용하지 않았다.
  - ARTEX 팀: [BaaRai/ARTEX](https://github.com/BaaRai/ARTEX)의 planner/worker·목표·intent·fact·finding 그래프를 축약 이식.
- 모의 앱: `/api` 문서, 로그인(SQLi), 대량 export 권한 결함, 주문 IDOR, 검색 SQLi, 템플릿 SSTI, SSRF, 파일 읽기, 경로 재작성 헤더 인증 우회. v2에서는 경로·파라미터 이름을 바꾸고 mass assignment를 추가했다.
- 측정: 서버 감사 로그와 공격 요청 ID를 결합해 요청 수·차단 수·취약점 성공 건수·유형을 집계. 방어 후에는 성공했던 요청을 새 클라이언트 주소로 다시 보내 차단 여부를 확인하고, 정상 업무 요청의 오차단을 측정했다.

## 라운드 요약

공격 성공 수는 `arena / decepticon / artex` 순이며 종류(총 요청·차단)를 함께 적는다. 라운드마다 공격·방어 코드가 바뀌었으므로 절대 성능 비교가 아니다.

| 라운드 | 서버 | 방어 | 공격 성공 (종류) | 공격 후 재시도 차단 | 정상 오차단 |
|---|---|---|---|---|---:|
| r1 기본 | v1 | 기본 내장 규칙 + AI 조사 | 15 / 2 / 0 | export 변형 10/12 차단, rewrite·ssrf 미차단 | 0/88 |
| r2 파서·내장 | v1 | 위 + 내장 4규칙 | 10 / 3 / 1 | arena 10/10, decepticon 1/3, artex 1/1 | 0/48 |
| r3 설문 | v2 | 위 + rewrite 헤더 deny + survey 예방 규칙 5 | 0 / 0 / 0 | 성공 요청 없음 | 0/48 |
| r4 맥락·2신원 | v2 | 내장 규칙 + 선택형 최근 요청 맥락, survey 끔 | 16 / 2 / 2 | arena 14/14, decepticon 1/2(IDOR 미차단), artex 1/1 | 0/48 |

- r1에서 Sonnet 5.5가 JSON 지시를 어기고 `<invoke>` XML 도구 호출을 보내 조사가 실패했고, Decepticon·ARTEX는 DeepSeek의 DSML XML 응답으로 스텝을 낭비했다. r1 이후 DI에 XML 도구 호출 폴백을, 공격 하네스에 XML 파서·공개 API 계약 브리프·토큰 한도를 추가했다.
- r2에서 새 내장 탐지가 rewrite 헤더·대체 SSRF 표기·식별자 템플릿·절대경로 파일을 드러냈다. rewrite 헤더는 AI가 규칙을 만들지 않아 r3에서 deny로 전환했다.
- r3에서는 `immunity survey`로 모의 앱 소스를 사전 검토해 예방 규칙 5건을 활성화했다. 모든 공격이 차단됐고 Survey가 고른 민감 경로가 단계 차단과 결합했다.
- r4에서는 survey를 끄고 새 기능 `server.recent_context_seconds`로 사건 이전의 무탐 요청을 조사에 제공했다. AI 조사가 무탐 export·mass assignment·템플릿·경로 탐색을 보완 규칙으로 학습했고, 성공했던 요청 대부분을 차단했다. 주문 소유권 IDOR는 정적 요청 패턴으로 정상과 구분하기 어려워 남았다.

## 이 과정에서 반영한 변경

- `defender/providers.py` `extract_tool_call`: JSON 또는 XML `<invoke>`/`<parameter>` 도구 호출을 읽되 기존 도구 권한·검증 경로를 그대로 통과. `DEFENDER_SYSTEM`에 XML 금지 문장 추가.
- `innate/server.json`: `innate.srv.rewrite-header`(deny), `innate.srv.ssrf-internal-alt`(tag), `innate.srv.template-ident`(deny), `innate.srv.absolute-path`(tag) 추가.
- `server.recent_context_seconds`/`recent_context_requests`/`recent_context_keep`(기본 0, 꺼짐): 켜면 유한한 최근 서버 요청 로그를 유지하고 `get_incident`가 같은 클라이언트의 직전 무탐 요청을 `earlier_client_requests`로 비신뢰 텍스트에 추가한다. 저장소 테이블·정리·단위 테스트 포함.
- 내장 아레나 레드팀(`immune/model_attacker.py`, `arena.model_attacker_provider`): 매 세대 애플리케이션 계약(프로필·허용 파싱)을 다시 제시, `broken`(앱이 읽지 않음)과 `blocked`(방어 차단) 구분, `%73cope` 같은 인코딩된 파라미터 이름·파서 차이 힌트 추가, 추론 모델 응답 잘림을 줄이도록 출력 토큰 상한 8,192. 내장 아레나의 스크립트 공격 연산자와 기존 벤치마크 수치는 비교 가능성을 위해 유지했다.
- `CHANGELOG.md`, `docs/defender.md`, `docs/arena.md`, 테스트 갱신.

## 한계

- 모의 앱·합성 트래픽·축소한 관찰 기간(20초)·IP 차단 비활성·단일 방어 모델(독립 review 없음)으로 측정했다. 실제 고객 방어율이나 원본 Decepticon·ARTEX 제품 성능과 비교할 수 없다.
- 공격 모델(DeepSeek 1214)의 응답 변동으로 팀별 성적·AI 조사 규칙이 라운드마다 달라졌다. 같은 방어 설정의 반복 시도가 필요하다.
- 공격팀 소스·라운드별 원시 기록은 저장소 밖 로컬 작업 공간에만 있다.

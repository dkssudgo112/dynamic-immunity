# CLI 레퍼런스

[English](cli.md) · **한국어** · [Dynamic Immunity](../README.ko.md) · [사용 설명서](README.ko.md) · [onboard](cli-onboard.ko.md) · [control](cli-control.ko.md)

현재 소스 트리에는 최상위 명령이 68개 있습니다. 이 문서에서는 기본 명령과 AI 프로필, WAF를 다룹니다. [제품 연동](cli-onboard.ko.md) 하위 명령 80개와 [현장 제어](cli-control.ko.md) 하위 명령 49개는 별도 문서에서 확인할 수 있습니다.

```text
immunity [--home HOME] COMMAND [ARGUMENTS] [OPTIONS]
immunity proxy --help
```

설치 버전은 `immunity --version`으로 확인합니다. `--home HOME`은 명령 앞에 둡니다. 일반 명령은 `IMMUNITY_HOME`, 가장 가까운 `.immunity` 폴더, `~/.immunity` 순으로 찾습니다. `init`은 `--home`을 생략하면 현재 디렉터리에 홈을 만듭니다. 에이전트 훅은 환경 변수와 프로젝트 위치를 사용합니다.

대괄호는 선택 인자, 중괄호는 선택 가능한 값, 말줄임표는 추가 인자를 나타냅니다. 명령 끝에 `-h` 또는 `--help`를 붙여 도움말을 봅니다. 표에 적힌 기본값은 명령행 파서 기준이며 선택한 모드에 따라 추가 조건이 있습니다.

| 작업&nbsp;분류 | 명령 바로가기 |
|---|---|
| [시작과 상태 확인](#시작과-상태-확인) | [`protect`](#protect) · [`init`](#init) · [`demo`](#demo) · [`status`](#status) · [`dashboard`](#dashboard) · [`incidents`](#incidents) · [`memory`](#memory) · [`knowledge`](#knowledge) · [`outcomes`](#outcomes) |
| [웹 서비스](#웹-서비스) | [`proxy`](#proxy) · [`authz`](#authz) · [`edge`](#edge) · [`prepare`](#prepare) · [`waf`](#waf) · [`waf install`](#waf-install) · [`waf compare`](#waf-compare) · [`waf status`](#waf-status) · [`waf validate`](#waf-validate) · [`waf mode`](#waf-mode) · [`waf review`](#waf-review) |
| [에이전트 보호](#에이전트-보호) | [`install-hooks`](#install-hooks) · [`hook`](#hook) · [`mcp-proxy`](#mcp-proxy) · [`mcp`](#mcp) |
| [AI 프로필](#ai-프로필) | [`ai`](#ai) · [`ai catalog`](#ai-catalog) · [`ai setup`](#ai-setup) · [`ai add`](#ai-add) · [`ai auth`](#ai-auth) · [`ai edit`](#ai-edit) · [`ai route`](#ai-route) · [`ai policy`](#ai-policy) · [`ai test`](#ai-test) · [`ai models`](#ai-models) · [`ai status`](#ai-status) · [`ai usage`](#ai-usage) · [`ai off`](#ai-off) · [`ai remove`](#ai-remove) |
| [사건 대응](#사건-대응) | [`defender`](#defender) · [`escalate`](#escalate) · [`release`](#release) · [`antibody`](#antibody) · [`keep`](#keep) · [`check-normal`](#check-normal) · [`learn`](#learn) · [`cycle`](#cycle) · [`vaccine`](#vaccine) · [`fleet`](#fleet) |
| [승인과 업데이트](#승인과-업데이트) | [`approvals`](#approvals) · [`review-buttons`](#review-buttons) · [`feed`](#feed) · [`adapt`](#adapt) · [`watch`](#watch) · [`virtual`](#virtual) · [`respond`](#respond) · [`update`](#update) · [`survey`](#survey) · [`patch`](#patch) · [`spots`](#spots) · [`experience`](#experience) · [`owners`](#owners) · [`contract`](#contract) · [`canary`](#canary) |
| [학습과 평가](#학습과-평가) | [`drill`](#drill) · [`arena`](#arena) · [`dream`](#dream) · [`evolve`](#evolve) · [`hypotheses`](#hypotheses) · [`research-library`](#research-library) · [`benchmarks`](#benchmarks) · [`observer`](#observer) · [`workflow`](#workflow) · [`signals`](#signals) · [`web-profile`](#web-profile) · [`web-users`](#web-users) |
| [오프라인 검토](#오프라인-검토) | [`gaps`](#gaps) · [`flow-review`](#flow-review) · [`incident-review`](#incident-review) · [`review-cycle`](#review-cycle) · [`access-review`](#access-review) · [`workday-review`](#workday-review) |
| [기업 시스템 연동](#기업-시스템-연동) | [`onboard`](#onboard) · [`control`](#control) |

## 시작과 상태 확인

[관련 안내](README.ko.md) · [명령 목록으로](#cli-레퍼런스)

### `protect`

웹 프록시에만 `--waf off|observe|enforce`를 지정할 수 있습니다. [승인된 차단과 원복](waf.ko.md)을 참고하세요.

`SITE`를 운영자만 관리하는 전용 경로로 바꾸고 앞의 네 가지 실행 방식 중 하나를 선택한다. 기존 승인 권한이 있는 운영자 터미널에서 시작한다. 마지막 명령은 별도 터미널에서 같은 홈의 상태를 읽는다.

```sh
immunity --home SITE protect --ai --upstream http://127.0.0.1:8000
immunity --home SITE protect --authz nginx
immunity --home SITE protect --mcp reports -- python reports_server.py
immunity --home SITE protect --worker
immunity --home SITE status --json
```

`--source FOLDER`를 붙이면 [애플리케이션의 소스 폴더](deployment.md#code-fixes)를 함께 지정한다. 홈의 설정에 저장되므로 한 번만 지정하면 된다.

| 연결 | 자동으로 하는 일 | 운영자가 확인할 점 |
|---|---|---|
| `--upstream` | 원본의 유인 경로 중복을 GET으로 확인하고 로컬 8080에서 HTTP를 검사한다. | 앞단에서 TLS를 처리하고 검사 포트로 보낸다. 원본 직접 접근을 제한한다. |
| `--authz` | `nginx`, `traefik`, `envoy` 중 지정한 헤더 규약으로 로컬 9191에서 판정한다. | [앞단 설정](#authz)을 적용하고 실제 요청을 확인한다. 본문은 볼 수 없다. |
| `--mcp` | 신뢰하는 stdio 서버를 실행하고 도구 호출을 검사한다. 진단은 표준 오류로만 보낸다. | MCP 클라이언트의 서버 명령을 바꾼다. 모델 설정은 앞서 별도 터미널의 [ai setup](#ai-setup)에서 마친다. |
| `--worker` | 등록한 훅, [업무 시스템](virtual-patching.ko.md), [권고 감시](watch.ko.md)에 쓰는 작업자를 실행한다. | 이미 초기화한 홈이 필요하다. 각 연결의 실제 작업 직전에 검사를 호출해야 한다. |

- 명시한 홈, `IMMUNITY_HOME`, 사용자 홈의 `.immunity` 순으로 고른다. 작업 폴더를 자동 탐색하지 않는다. 새 전용 홈은 `enforce`와 빈 모델 목록으로 시작한다. 기존 `observe` 설정, 저장된 미통과 시작 사례는 그대로 두고 실행을 중지한다. 해당 분야의 시작 사례가 없으면 그 사실을 알리고 시작한다.
- 두 HTTP 방식은 Python 엔진과 루프백 주소를 사용한다. `--port`로 포트를 바꿀 수 있다. MCP 하위 프로세스에는 실행 경로, 언어, 임시 폴더, 운영체제 실행 관련 환경 변수만 전달한다. 필요한 별도 인증은 서버 쪽에서 설정한다. 같은 OS 계정의 파일 접근은 별도 격리가 필요하다.
- `--ai`는 첫 실행에서 [모델 설정](ai-gateway.ko.md)을 연다. 역할 5는 사건·권고·연구 자료의 사용을 함께 허용한다. 연구만 허용하려면 2를 선택한다. 비용 한도와 전송 범위를 확인한다. 기존 프로필은 옵션을 생략해도 권한대로 동작한다. 구형 자동 탐색 홈에서는 명시적으로 `ai setup` 또는 `ai off`를 먼저 실행한다.
- 활성 모델이 없어도 내장 규칙은 동작한다. 모델은 요청 경로 밖에서 동작하고 같은 홈에서 한 작업자만 대기열을 처리한다. `virtual`과 `watch` 설정, 독립 검증과 승인 요건은 유지된다. 작업자를 끈 홈은 이 설정을 유지한다.
- `engine.protect_last_decision`은 이 명령으로 시작한 연결에서 실제 판정이 있었던 최근 시각을 종류별로 남긴다. 기록은 약 2초마다 반영된다. 시작 검사, 상태 조회, 과부하로 건너뛴 판정은 제외된다. 과거 기록은 재시작 뒤에도 남으므로 새 요청 전후 시각을 비교한다. `defender.worker.lease`는 작업자 상태다. 이 둘만으로 모든 경로가 보호되거나 모델 호출이 성공했다고 판단할 수 없다.

### `init`

설치 디렉터리를 만들거나 설정을 갱신합니다.

`immunity init [OPTIONS]`

다음 중 최대 하나를 선택합니다　`--ai`, `--no-ai`.

| 옵션 | 동작과 값 |
|---|---|
| `--ai` | 대화형 모델 설정 실행 |
| `--no-ai` | 모델 호출을 끄고 로컬 학습 유지 |
| `--upstream UPSTREAM` | 초기화할 때 원본 서버의 유인용 경로 충돌 검사 |
| `--mode MODE` | 차단 판정을 적용하거나 관찰만 수행. 신규 기본값은 `enforce` · `enforce`, `observe` |
| `--source FOLDER` | [애플리케이션의 소스 폴더](deployment.md#code-fixes). 패키지 취약점을 확인하고, 허용한 모델이 지금과 코드가 바뀐 뒤에 점검 |
| `--survey PATH` | 이 소스 디렉터리를 모델에 검토 요청 |
| `--recommended` | 이미 있는 설치에도 [새 설치에서 켜지는 기능](README.ko.md#전체-기능과-기본값)을 켬. 직접 정한 설정은 그대로 둠 |

### `demo`

임시 환경에서 실행합니다. 연결된 모델은 `--live`를 지정할 때만 사용합니다.

`immunity demo [OPTIONS] [{server,agent,cve,dashboard,all}]`

기본값 `NAME = server`.

| 옵션 | 동작과 값 |
|---|---|
| `--slow` | 데모 단계 사이에 일시 정지 |
| `--live` | 지원하는 데모에서 연결한 모델 사용. 비용 발생 가능 |

### `status`

엔진, 작업자와 모델 연결 상태를 확인합니다.

`immunity status [OPTIONS]`

| 옵션 | 동작과 값 |
|---|---|
| `--json` | 기계 처리용 JSON 출력 |

### `dashboard`

루프백 대시보드를 운영자 터미널에서 시작합니다. 최초 5분 이내에 터미널의 일회용 코드를 입력하세요. 로그인은 해당 브라우저 탭에서 1시간 동안 유효합니다. 조회·결정 API와 지표도 인증을 요구합니다. 터미널이 없는 프로세스는 코드를 로그에 남기지 않습니다. 채널 승인자가 지정된 요청은 해당 채널에서 결정합니다.

`immunity dashboard [OPTIONS]`

| 옵션 | 동작과 값 |
|---|---|
| `--port PORT` | 리스너 또는 접속 대상 포트 · 기본값 `9190` |

### `incidents`

최근 사건을 조회합니다. ID를 지정하면 해당 사건의 기록과 판정, 조치를 표시합니다.

`immunity incidents [OPTIONS] [ID]`

| 옵션 | 동작과 값 |
|---|---|
| `--limit LIMIT` | 최대 표시 건수 · 기본값 `20` |

### `memory`

수집 재개 지점과 실험 이력을 확인합니다.

`immunity memory [OPTIONS]`

| 옵션 | 동작과 값 |
|---|---|
| `--kind KIND` | 이력 종류 선택 · `sensor`, `incident`, `rule`, `feed`, `experiment`, `research`, `drill`, `arena`, `dream`, `hypothesis`, `benchmark`, `signal` |
| `--subject SUBJECT` | 이전 결과에 표시된 출처 또는 지문 |
| `--limit LIMIT` | 최대 표시 건수 · 기본값 `30` |
| `--before BEFORE` | 이전 페이지의 커서로 조회 계속 |

### `knowledge`

[방어 지식 그래프](knowledge.ko.md)에서 사건별 근거와 보호 범위를 추적합니다. 관리자의 설치 홈을 지정하세요.

```sh
immunity --home "$HOME/.immunity-site" knowledge status
immunity --home "$HOME/.immunity-site" knowledge list incident --limit 20
immunity --home "$HOME/.immunity-site" knowledge trace --incident INCIDENT_ID
immunity --home "$HOME/.immunity-site" knowledge trace --id NODE_ID --depth 3 --limit 64
immunity --home "$HOME/.immunity-site" knowledge reconcile
```

조회 깊이는 1~6단계입니다. 명시적으로 설정한 경우에만 `serve`와 `pull`로 보완 경보 후보를 공유합니다. `mirror`는 전용 PostgreSQL로 한 서버의 조회용 사본을 전송합니다.

### `outcomes`

자료 출처별로 측정한 결과와 관측 누락을 확인합니다.

`immunity outcomes [OPTIONS]`

| 옵션 | 동작과 값 |
|---|---|
| `--days DAYS` | 보고 기간(일) · 기본값 `30` |
| `--source SOURCE` | 검사할 근거의 출처 선택 · `operator`, `runtime`, `replay`, `loopback` |
| `--daily` | UTC 기준 일별 합계 포함 |
| `--continuity` | 관측 누락과 미확인 결과의 범위 표시 |
| `--labels LABELS` | 담당자가 확인한 판정 JSON 배열을 로컬에서 가져오기 |
| `--assets` | 직전 검사에서 확인한 패키지 정보 포함 |

## 웹 서비스

[관련 안내](deployment.md) · [명령 목록으로](#cli-레퍼런스)

### `proxy`

전달 전에 HTTP 요청을 검사합니다. 로컬 전용이면 루프백에 바인딩합니다. 시작할 때 원본 서버에 유인용 경로가 있는지 조회합니다.

`immunity proxy --upstream UPSTREAM [OPTIONS]`

| 옵션 | 동작과 값 |
|---|---|
| `--waf MODE` | 이번 실행에 적용할 모드. 차단에는 검증과 승인 필요 |
| `--waf-shadow` | 요청 사본을 로컬 관찰기에 전달하고 판정은 비교에만 사용 |
| `--prepare SECONDS` | 포트를 열기 전에 검증 통과 요구. 대기 시간은 초 단위 |
| `--upstream UPSTREAM` | 원본 서버 URL. 시작 시 유인용 경로와 충돌 여부 확인 · **필수** |
| `--listen LISTEN` | 리스너 바인딩 주소 · 기본값 `0.0.0.0:8080` |
| `--cert CERT` | TLS 인증서 경로 |
| `--key KEY` | TLS 개인 키 파일 경로 |
| `--engine ENGINE` | HTTP 엔진 선택. 자동 모드는 지원되는 환경에서 사용 가능한 Edge 우선 · `auto`(기본값), `edge`, `python` |
| `--no-defender` | 이 프로세스에서 백그라운드 작업자를 시작하지 않음 |
| `--dashboard PORT` | 이 포트에 로컬 대시보드 시작 |

### `authz`

기존 프록시가 보낸 메타데이터로 요청 전달 여부를 판정합니다.

`immunity authz [OPTIONS]`

| 옵션 | 동작과 값 |
|---|---|
| `--prepare SECONDS` | 본문이 필요 없는 시작 검사 대기 시간(초) |
| `--proxy PROXY` | 이 리스너가 신뢰할 프록시 종류를 고정합니다. `server.authz_proxy` 기본값은 `nginx`입니다. Traefik과 Envoy는 각각 `traefik`, `envoy`를 지정합니다. |
| `--listen LISTEN` | 리스너 바인딩 주소 · 기본값 `127.0.0.1:9191` |
| `--edge` | 별도 Edge용 정책 파일과 이벤트 기록을 동기화 |
| `--engine ENGINE` | HTTP 엔진 선택. 자동 모드는 지원되는 환경에서 사용 가능한 Edge 우선 · `auto`(기본값), `edge`, `python` |
| `--print-nginx` | nginx 설정을 출력하고 종료 |
| `--no-defender` | 이 프로세스에서 백그라운드 작업자를 시작하지 않음 |
| `--dashboard PORT` | 이 포트에 로컬 대시보드 시작 |

### `edge`

별도 운영하는 Rust Edge에 전달할 HTTP 정책을 내보냅니다.

`immunity edge [OPTIONS] {policy}`

| 옵션 | 동작과 값 |
|---|---|
| `--out OUT` | 출력 파일 |
| `--write` | 로컬 Edge 디렉터리에 정책 기록 |

### `prepare`

포트를 열기 전에 허용·제한 사례를 검증합니다. 차단 모드와 등록된 업무 예시가 필요합니다.

`immunity prepare [OPTIONS]`

| 옵션 | 동작과 값 |
|---|---|
| `--wait SECONDS` | 활성화를 기다릴 최대 시간(초) · 기본값 `0` |
| `--check-only` | 규칙을 제출하거나 승격하지 않고 현재 판정 확인 |
| `--surface SURFACE` | 평가 대상 선택 · 기본값 `server` · `server`, `agent` |

### `waf`

로컬 관찰기나 저장된 WAF 판정과 비교합니다.

`immunity waf COMMAND --help`

### `waf install`

웹 휠의 실행 파일을 설치하거나 Go로 검증된 작업자를 빌드합니다.

`immunity waf install [OPTIONS]`

| 옵션 | 동작과 값 |
|---|---|
| `--crs-directory CRS_DIRECTORY` | 지정된 버전의 기존 CRS 소스 디렉터리 사용 |

### `waf compare`

로컬 JSONL 파일을 재생합니다. 요청은 서비스로 전달하지 않습니다.

`immunity waf compare [OPTIONS] INPUT`

| 옵션 | 동작과 값 |
|---|---|
| `--recorded` | Coraza를 실행하지 않고 기존 WAF 판정 사용 |

### `waf status`

설치 상태와 대기열, 관찰 실패 내역을 확인합니다.

`immunity waf status`

### `waf validate`

별도 라벨로 검증한 뒤 원본 주소와 빌드에 묶인 승인을 요청합니다. 승인 후 같은 주소로 재시작합니다.

`immunity waf validate INPUT --upstream URL [--on-error di|deny] [--timeout-ms 100]`

### `waf mode`

대기 중인 요청과 기존 승인을 철회합니다. 재시작 후 적용됩니다.

`immunity waf mode off|observe`

### `waf review`

최근 판정 차이를 담당자 근거로 분류합니다. 미확인은 연구에 반영하지 않습니다.

`immunity waf review EVENT_ID normal|restricted|unknown`

## 에이전트 보호

[관련 안내](deployment.md) · [명령 목록으로](#cli-레퍼런스)

### `install-hooks`

Claude Code 설정을 출력합니다. 쓰기를 선택하면 기존 설정을 백업한 뒤 병합합니다.

`immunity install-hooks [OPTIONS]`

| 옵션 | 동작과 값 |
|---|---|
| `--write` | 설정 파일에 훅 병합 |
| `--scope SCOPE` | 프로젝트 또는 현재 사용자 계정에 설치 · 기본값 `project` · `project`, `user` |

### `hook`

설치 시 인터프리터와 가드 홈의 절대 경로를 저장합니다. 이전 설치는 신뢰하는 디렉터리에서 `immunity --home GUARD_HOME install-hooks --write`로 갱신합니다. 사용자 설치는 `--scope user`를 추가합니다. 홈을 지정하지 않은 수동 호출은 `IMMUNITY_HOME` 또는 사용자 홈의 `.immunity`만 사용합니다. 가까운 다른 설정이나 손상된 설정이 있으면 실행 전에 확인을 요청합니다. 인식된 에이전트 세션에서는 운영자 변경 명령을 거부합니다.

`immunity hook`

### `mcp-proxy`

표준 입출력 MCP 서버를 감쌉니다. 실행 파일과 인자 앞에 `--`를 둡니다.

`immunity mcp-proxy --name NAME [OPTIONS] -- COMMAND ...`

| 옵션 | 동작과 값 |
|---|---|
| `--name NAME` | 서버 또는 공유 묶음 이름 · **필수** |
| `--session SESSION` | 연관 도구 호출이 공유하는 세션 ID |

### `mcp`

도구 정의는 `pins`로 조회합니다. 보류된 정의를 검토한 뒤에만 `approve SERVER TOOL`로 승인합니다.

`immunity mcp {pins,approve} [SERVER] [TOOL]`

## AI 프로필

[관련 안내](ai-gateway.ko.md) · [명령 목록으로](#cli-레퍼런스)

### `ai`

현재 설치 환경의 모델 연결과 권한을 관리합니다.

`immunity ai COMMAND --help`

### `ai catalog`

네트워크 호출 없이 설치된 CLI와 사용 가능한 인증 방식을 확인합니다.

`immunity ai catalog`

### `ai setup`

대화형으로 모델을 설정합니다. 연결 확인을 선택하면 실제 요청을 보냅니다.

`immunity ai setup`

### `ai add`

이름을 지정해 프로필을 추가합니다. 연결 시험 전 전송할 자료와 작업 권한, 비용을 확인하세요.

`immunity ai add --provider PROVIDER [OPTIONS] NAME`

다음 중 최대 하나를 선택합니다　`--auth`, `--key-env`, `--key-file`, `--key-stdin`, `--prompt-key`, `--no-auth`.

| 옵션 | 동작과 값 |
|---|---|
| `--probe` | 합성 자료로 실제 모델 연결 시험. 비용 발생 가능 |
| `--storage STORAGE` | 프롬프트 또는 표준 입력으로 받은 인증 정보 저장 방식 · POSIX 기본값 `file`, Windows 기본값 `keyring` |
| `--auth REF` | 순서대로 시도할 인증 정보 참조 · 반복 가능 |
| `--key-env NAME` | 인증 정보가 담긴 환경 변수명. 비밀값 직접 입력 금지 |
| `--key-file PATH` | 비공개 인증 파일 경로 |
| `--key-stdin` | 표준 입력으로 받은 키를 비공개로 저장 |
| `--prompt-key` | 화면에 표시하지 않고 키 입력 |
| `--no-auth` | 숫자 루프백 주소에서만 인증 없는 추론 허용 |
| `--provider PROVIDER` | 프리셋 하나 선택 · **필수** · `codex`, `claude`, `agy`, `gemini`, `openai`, `openai-responses`, `anthropic`, `google`, `azure`, `vertex`, `bedrock`, `ollama`, `lmstudio`, `vllm`, `llamacpp`, `localai`, `mlx`, `litellm`, `custom`, `custom-responses`, `custom-messages`, `custom-gemini`, `openrouter`, `groq`, `deepseek`, `mistral`, `xai`, `together`, `fireworks`, `cerebras`, `cohere`, `huggingface`, `deepinfra`, `nvidia`, `moonshot`, `moonshot-cn`, `qwen`, `qwen-cn`, `zai`, `venice`, `novita`, `baseten`, `featherless`, `chutes`, `requesty`, `stepfun`, `atlas` |
| `--url URL` | 사용자 지정 API 기본 URL |
| `--region REGION` | Bedrock에 사용할 AWS 리전 |
| `--mode MODE` | 모델 호출 경로 설정 · `off`, `local`, `routed` |
| `--model MODEL` | 모델 ID |
| `--roles ROLES` | 쉼표로 구분한 역할 목록 |
| `--allow ALLOW` | 쉼표로 구분한 전송 허용 데이터 종류 |
| `--actions ACTIONS` | 허용할 작업을 notify, propose, contain 중 선택 |
| `--flat-usd FLAT_USD` | 호출당 비용(USD) |
| `--input-per-million INPUT_PER_MILLION` | 입력 100만 토큰당 비용(USD) |
| `--output-per-million OUTPUT_PER_MILLION` | 출력 100만 토큰당 비용(USD) |
| `--daily-calls DAILY_CALLS` | UTC 기준 하루 최대 호출 수 |
| `--max-input-bytes MAX_INPUT_BYTES` | 호출당 입력 바이트 상한 |
| `--max-output-tokens MAX_OUTPUT_TOKENS` | 호출당 출력 토큰 상한 |
| `--daily-tokens DAILY_TOKENS` | 일일 토큰 한도 |
| `--daily-usd DAILY_USD` | 예상 일일 비용 한도(USD) |

### `ai auth`

인증 정보를 참조할 위치를 교체하거나 추가합니다.

`immunity ai auth [OPTIONS] NAME`

다음 중 최대 하나를 선택합니다　`--auth`, `--key-env`, `--key-file`, `--key-stdin`, `--prompt-key`, `--no-auth`.

| 옵션 | 동작과 값 |
|---|---|
| `--probe` | 합성 자료로 실제 모델 연결 시험. 비용 발생 가능 |
| `--storage STORAGE` | 프롬프트 또는 표준 입력으로 받은 인증 정보 저장 방식 · POSIX 기본값 `file`, Windows 기본값 `keyring` |
| `--auth REF` | 순서대로 시도할 인증 정보 참조 · 반복 가능 |
| `--key-env NAME` | 인증 정보가 담긴 환경 변수명. 비밀값 직접 입력 금지 |
| `--key-file PATH` | 비공개 인증 파일 경로 |
| `--key-stdin` | 표준 입력으로 받은 키를 비공개로 저장 |
| `--prompt-key` | 화면에 표시하지 않고 키 입력 |
| `--no-auth` | 숫자 루프백 주소에서만 인증 없는 추론 허용 |
| `--append` | 기존 참조를 유지하고 인증 정보 추가 |

### `ai edit`

기존 프로필의 모델, 역할, 권한, 한도와 단가를 변경합니다.

`immunity ai edit [OPTIONS] NAME`

| 옵션 | 동작과 값 |
|---|---|
| `--clear CLEAR` | 이 프로필의 한도 해제 · 반복 가능 · `daily_calls`, `max_input_bytes`, `max_output_tokens`, `daily_tokens`, `daily_usd` |
| `--probe` | 합성 자료로 실제 모델 연결 시험. 비용 발생 가능 |
| `--model MODEL` | 모델 ID |
| `--roles ROLES` | 쉼표로 구분한 역할 목록 |
| `--allow ALLOW` | 쉼표로 구분한 전송 허용 데이터 종류 |
| `--actions ACTIONS` | 허용할 작업을 notify, propose, contain 중 선택 |
| `--flat-usd FLAT_USD` | 호출당 비용(USD) |
| `--input-per-million INPUT_PER_MILLION` | 입력 100만 토큰당 비용(USD) |
| `--output-per-million OUTPUT_PER_MILLION` | 출력 100만 토큰당 비용(USD) |
| `--daily-calls DAILY_CALLS` | UTC 기준 하루 최대 호출 수 |
| `--max-input-bytes MAX_INPUT_BYTES` | 호출당 입력 바이트 상한 |
| `--max-output-tokens MAX_OUTPUT_TOKENS` | 호출당 출력 토큰 상한 |
| `--daily-tokens DAILY_TOKENS` | 일일 토큰 한도 |
| `--daily-usd DAILY_USD` | 예상 일일 비용 한도(USD) |

### `ai route`

역할별 프로필과 호출 순서를 교체합니다. 목록이 비어 있으면 해당 역할을 끕니다.

`immunity ai route {triage,investigate,review,advisory,research,adapter,adapter_review,normal_check,arena,demo,survey,patch} [PROFILES ...]`

### `ai policy`

설치 환경 전체의 전송 대상과 공통 한도를 설정합니다.

`immunity ai policy [OPTIONS]`

| 옵션 | 동작과 값 |
|---|---|
| `--mode MODE` | 모든 프로필에 적용할 전송 정책 · `off`, `local`, `routed` |
| `--clear CLEAR` | 사용자 지정 한도 해제 · 반복 가능 · `daily_calls`, `max_input_bytes`, `max_output_tokens`, `daily_tokens`, `daily_usd` |
| `--daily-calls DAILY_CALLS` | UTC 기준 하루 최대 호출 수 |
| `--max-input-bytes MAX_INPUT_BYTES` | 호출당 입력 바이트 상한 |
| `--max-output-tokens MAX_OUTPUT_TOKENS` | 호출당 출력 토큰 상한 |
| `--daily-tokens DAILY_TOKENS` | 일일 토큰 한도 |
| `--daily-usd DAILY_USD` | 예상 일일 비용 한도(USD) |

### `ai test`

프로필 하나 또는 `all`에 실제 확인 요청을 보냅니다. 비용이 들 수 있습니다. `ai probe`도 같은 명령입니다.

`immunity ai test NAME`

### `ai models`

지원하는 엔드포인트에 모델 목록을 요청합니다.

`immunity ai models NAME`

### `ai status`

모델을 호출하지 않고 프로필, 역할 배정과 이전 검증 결과를 조회합니다.

`immunity ai status`

### `ai usage`

호출량, 예산과 차단된 시도 수를 조회합니다.

`immunity ai usage [OPTIONS]`

| 옵션 | 동작과 값 |
|---|---|
| `--days DAYS` | 보고 기간(일) · 기본값 `1` |

### `ai off`

프로필은 보존하고 모델 호출을 끕니다. 실행 중인 작업자는 재시작하세요.

`immunity ai off`

### `ai remove`

프로필 연결을 해제합니다. 저장된 인증 정보는 별도로 삭제해야 합니다.

`immunity ai remove NAME`

## 사건 대응

[관련 안내](rules.md) · [명령 목록으로](#cli-레퍼런스)

### `defender`

상시 실행, 한 번 처리 또는 상태 조회를 선택합니다. 프록시와 인가 서비스는 기본적으로 작업자를 함께 시작합니다.

`immunity defender [OPTIONS] {run,once,status}`

| 옵션 | 동작과 값 |
|---|---|
| `--interval INTERVAL` | 작업자 점검 주기(초) · 기본값 `5` |
| `--items ITEMS` | 한 번에 처리할 최대 작업 수 · 기본값 `5` |

### `escalate`

접속자 또는 세션을 지정해 수동으로 제한합니다.

`immunity escalate [OPTIONS] PRINCIPAL`

| 옵션 | 동작과 값 |
|---|---|
| `--stage STAGE` | 적용할 위험 단계 · 기본값 `blocked` · `watch`, `quarantine`, `blocked` |
| `--minutes MINUTES` | 제한 기간(분) · 기본값 `60` |
| `--reason REASON` | 조치 사유 · 기본값 `operator decision` |

### `release`

선택한 접속자나 세션의 제한과 상태를 초기화합니다. 운영자 전용입니다.

`immunity release PRINCIPAL`

### `antibody`

학습한 규칙을 확인합니다. 규칙을 철회하거나 오탐으로 신고하면 적용 정책이 바뀝니다.

`immunity antibody {list,show,retire,false-positive} [ID]`

### `keep`

계속 허용할 요청을 조회·등록·삭제합니다. 새 요청과 충돌하는 학습 규칙은 철회될 수 있습니다.

`immunity keep [OPTIONS] [{list,add,remove}] [EXAMPLE ...]`

기본값 `ACTION = list`.

| 옵션 | 동작과 값 |
|---|---|
| `--surface SURFACE` | 평가 대상 선택 · 기본값 `server` · `server`, `agent` |

### `check-normal`

활성 또는 관찰 중인 HTTP 차단 규칙과 등록된 정상 예시의 충돌을 확인합니다. 충돌이 있으면 종료 코드가 1일 수 있습니다.

`immunity check-normal [OPTIONS]`

| 옵션 | 동작과 값 |
|---|---|
| `--provider PROVIDER` | 정상 프로필을 추가할 선택형 공급자 |
| `--model MODEL` | 모델 ID |

### `learn`

최근 위험 이벤트에서 로컬 학습기로 규칙을 제안합니다.

`immunity learn`

### `cycle`

규칙을 평가해 적용, 기각 또는 만료 처리합니다.

`immunity cycle`

### `vaccine`

검증한 규칙을 묶어 공유합니다. 수신 측에서 다시 검증합니다.

`immunity vaccine [OPTIONS] {export,import,revoke} FILE`

| 옵션 | 동작과 값 |
|---|---|
| `--name NAME` | 서버 또는 공유 묶음 이름 |
| `--sha256 SHA256` | 독립 검토한 입력의 SHA-256 해시 |

### `fleet`

허브를 시작하거나 지정한 URL의 허브에 참여하고 동기화 상태를 확인합니다.

`immunity fleet [OPTIONS] {serve,join,status} [URL]`

| 옵션 | 동작과 값 |
|---|---|
| `--listen LISTEN` | 허브 바인딩 주소. 기본값은 `0.0.0.0:9292` |
| `--certfile CERTFILE` | 허브 TLS 인증서 파일 |
| `--keyfile KEYFILE` | 허브의 별도 개인 키 파일 |
| `--cafile CAFILE` | 허브 검증용 CA 인증서 |

## 승인과 업데이트

[관련 안내](channels.md) · [명령 목록으로](#cli-레퍼런스)

### `approvals`

요청을 조회하고 질문하거나 결정을 기록합니다. `show ID`로 원본을 먼저 확인합니다.

`immunity approvals [OPTIONS] [{list,show,approve,deny,info,ask,analyze,research}] [ID]`

기본값 `ACTION = list`.

| 옵션 | 동작과 값 |
|---|---|
| `--question QUESTION` | 검토 중인 요청에 대한 추가 질문 |
| `--by BY` | 판정 기록에 남길 담당자 이름 · 기본값 `operator` |

### `review-buttons`

Slack·Discord 버튼의 서명된 콜백을 루프백에서 수신합니다. 대기열에 들어온 클릭은 작업자가 처리합니다.

`immunity review-buttons [OPTIONS]`

| 옵션 | 동작과 값 |
|---|---|
| `--port PORT` | 루프백 포트. 인가 서비스와 함께 사용하면 별도 포트 지정 · 기본값 `9191` |

### `feed`

등록한 소프트웨어와 보안 권고를 대조합니다. 외부 서비스에 접속할 수 있습니다.

`immunity feed [OPTIONS] [PATH]`

| 옵션 | 동작과 값 |
|---|---|
| `--no-rules` | 임시 규칙을 만들지 않고 결과만 보고 |

### `adapt`

소스 검토를 연결하거나 운영 근거만 사용해 승인형 보완 경보를 관리한다. [자료 구성과 두 세대 예제](adapt.ko.md)를 참고한다. `pin` 출력에는 비공개 경로가 포함된다.

```text
immunity adapt demo DIRECTORY --mode {source,runtime} [--long-term]
immunity adapt pin --root PROJECT --map FACT=FILE [--map FACT=FILE ...] (--claude RESULTS | --survey)
immunity adapt learn SERVICE
immunity adapt scan SERVICE
immunity adapt status SERVICE
immunity adapt withdraw SERVICE
```

### `watch`

신규 권고 ID를 수집하고 [등록한 서비스와 독립 근거를 대조](watch.ko.md)한다. 가상 패치와 정식 업데이트의 승인은 분리한다. `attest`는 별도 검증 시스템에서 실행한다.

```sh
immunity watch demo DIRECTORY --mode {source,runtime} --target TARGET [--grouped]
immunity watch run
immunity watch status
immunity watch attest KEY_ENV [--panel SLOT TRAIN CHECK] < reviewed.json
```

### `virtual`

기존 CVE 초안은 관찰 전용이다. [가상 패치](virtual-patching.ko.md)에서 서비스와 근거를 고정하고, 별도 승인 후 임시 제한과 회수를 관리한다.

```text
immunity virtual demo DIRECTORY --mode {source,runtime} --target TARGET [--fail-health] [--grouped]
immunity virtual prepare NAME [--news FILE]
immunity virtual status NAME
immunity virtual monitor NAME
immunity virtual withdraw NAME [--false-positive]
immunity virtual attest KEY_ENV
immunity virtual check TARGET
```

### `respond`

속보나 정기 점검을 기준으로 [긴급 업데이트](response.ko.md)를 검토합니다. `prepare`는 등록한 격리 시험을 실행하고 관리자 승인을 요청할 수 있습니다. `--news -`는 표준입력을 읽습니다.

```text
immunity respond demo DIRECTORY [--fail-health]
immunity respond scan [NAME] [--news FILE]
immunity respond prepare [NAME] [--news FILE]
immunity respond status NAME [--case ID] [--html FILE]
```

### `update`

등록된 업데이트를 보거나 지정한 작업의 승인을 요청합니다.

`immunity update [OPTIONS] {list,request} [NAME]`

| 옵션 | 동작과 값 |
|---|---|
| `--reason REASON` | 조치 사유 |

### `survey`

허가한 소스 코드와 설정을 연결된 모델로 검토합니다.

`immunity survey [OPTIONS] PATH`

| 옵션 | 동작과 값 |
|---|---|
| `--json` | 기계 처리용 JSON 출력 |

### `patch`

패치 이력을 조회하거나 별도 작업 사본에서 모델에 수정을 요청합니다. 병합에는 승인이 필요합니다.

`immunity patch [OPTIONS] {list,draft}`

| 옵션 | 동작과 값 |
|---|---|
| `--repo REPO` | 패치용 작업 사본을 만들 저장소 · 기본값 `.` |
| `--weakness WEAKNESS` | 최근 코드 점검 결과의 항목 번호 · 기본값 `0` |
| `--all` | 최근 점검에서 나온 결함을 변경 하나로 모두 수정 |

테스트가 실패하거나 다른 AI가 반대하면 패치를 작성한 AI에 그 내용을 돌려보내 최대 세 번까지 고칩니다. 승인 요청에는 마지막 테스트 결과와 검토 의견이 나옵니다. 검토하는 AI도 소스 코드를 읽으므로, [AI 게이트웨이](ai-gateway.ko.md)를 쓴다면 `survey` 역할에 배정된 프로필에만 검토를 맡깁니다.

### `spots`

코드 점검에서 찾았거나 공격에서 드러난 약점을 확인하고, 코딩 AI에 수정안 작성을 맡기거나 목록에서 뺍니다.

`immunity spots [OPTIONS] [{list,show,repair,dismiss,reopen}] [ID]`

| 옵션 | 동작과 값 |
|---|---|
| `--json` | 기계 처리용 JSON 출력 |

`list`는 약점마다 ID와 페이지, 상태, 지금까지 시도한 수정 내역을 보여 줍니다. `show`는 약점을 드러낸 요청까지 출력합니다. `repair`를 실행하면 코딩 AI가 소스 수정안을 작성합니다. AI가 수정안을 만들지 못하거나 사람이 거절하면 그 페이지에만 적용할 [입력 약속](#contract)을 대신 제안합니다. 어느 쪽이든 사람이 승인해야 적용됩니다. ID 없이 실행하면 실제로 뚫린 약점부터 한 번에 8개까지 처리합니다. 의도한 동작이라면 `dismiss`로 그 약점을 목록에서 빼고, 다시 넣으려면 `reopen`을 실행합니다. 상태별 뜻과 공격 뒤에 수정안을 자동으로 작성하게 하는 설정은 [약점 목록 설명](defender.md#weak-spots)(영문)에 있습니다.

### `experience`

다른 서비스가 공격을 겪으며 배운 내용을 이 서비스에 미리 적용합니다. 소스는 필요하지 않습니다.

`immunity experience [OPTIONS] [{show,status,case,learn,save,use,foresee,serve}] [FILE ...]`

| 옵션 | 동작과 값 |
|---|---|
| `--name NAME` | 사례에 적을 서비스 이름 |
| `--listen HOST:PORT` | `serve`에서 다른 서비스가 접속할 주소 · 기본값 `127.0.0.1:9293` |
| `--certfile FILE` · `--keyfile FILE` | `serve`에서 HTTPS 사용 |

`case FILE`은 이 서비스가 겪은 일을 파일로 저장합니다. `learn FILE...`은 이런 사례를 보고 규칙 작성 지침서를 고친 뒤 더 나은 쪽을 남깁니다. 지침서는 `show`로 확인하고, `save FILE`과 `use FILE`로 다른 서비스에 옮깁니다. `foresee`를 실행하면 AI가 이 서비스의 정상 요청과 지침서로 규칙을 씁니다. 새 규칙은 관찰부터 시작합니다. [`experience.auto`](defender.md#by-itself)를 켜면 작업자가 이 과정을 스스로 합니다. 지침서를 관리할 서버에서 `serve`를 실행해 두면 다른 서비스가 사례를 보내고 지침서를 받아 갑니다. 주고받은 내역은 `status`에 나옵니다. 사례 파일에는 기록된 요청이 들어 있으므로 회사 밖으로 내보내지 마세요. [동작 방식](defender.md#experience-from-other-services)(영문)

### `owners`

응답에 담긴 기록의 소유자를 구별할 수 있는 페이지를 보여 줍니다.

`immunity owners [OPTIONS]`

| 옵션 | 동작과 값 |
|---|---|
| `--json` | 기계 처리용 JSON 출력 |

`server.owners.mode`가 `observe`나 `enforce`일 때 프록시가 응답을 보고 배웁니다. [응답의 소유자 확인](owners.md)(영문)

### `contract`

페이지마다 받을 입력을 정해 두고 그 밖의 요청을 거부합니다. AI가 소스를 읽고 메서드, 매개변수, 값의 형식, 함께 쓰면 안 되는 값을 초안으로 작성합니다. 초안은 [`keep`](#keep)으로 등록한 정상 요청을 모두 받아들여야 하고, 다른 AI가 빠진 곳을 검토합니다. 사람이 승인하면 적용됩니다.

`immunity contract [OPTIONS] {draft,show,withdraw} [PATH]`

| 옵션 | 동작과 값 |
|---|---|
| `--file FILE` | AI 초안 대신 직접 쓴 JSON 약속 제출 |

`show`는 적용 중인 약속과 승인을 기다리는 약속, 최근 거부한 요청을 출력합니다. `withdraw`를 실행하면 바로 이전 판정으로 돌아갑니다. 내장 규칙이 등록된 정상 요청을 막으면, 약속을 지킨 요청에 한해 그 페이지에서만 규칙을 적용하지 않습니다. 다른 사용자의 기록을 요청하는 공격은 정상 요청과 모양이 같으므로 애플리케이션이나 [객체 접근 검사](object-access.ko.md)에서 소유자를 확인해야 합니다.

- 약속만 어긴 요청은 거부하고 기록만 남깁니다. 매개변수가 하나 더 붙은 링크인지 공격인지 약속만으로는 가릴 수 없기 때문입니다. 사건을 만들거나 보낸 쪽을 차단하지 않고, 그 요청에서 규칙을 배우지도 않습니다. `show`의 `refused`에 정상 요청이 보이면 약속이 너무 좁은 것입니다.
- 본문은 64KiB 미만이어야 합니다. `server.max_inspect_bytes`를 더 작게 설정했다면 그 값이 기준입니다. 기준 이상이면 뒷부분을 검사할 수 없어 거부합니다.
- 경로에 번호나 UUID가 들어가는 페이지는 `/orders/7`처럼 실제 경로 하나로 적습니다. 다른 번호에도 같은 약속이 적용되고, 번호 자체는 검사하지 않습니다. 이름처럼 그 밖의 값이 경로에 들어가는 페이지에는 약속을 정할 수 없습니다.
- `immunity authz`는 본문을 받지 않으므로 메서드와 쿼리만 검사합니다.
- Rust Edge는 이 판정을 Python 엔진에 맡깁니다. `immunity proxy`나 `immunity authz`를 이미 Rust Edge로 실행 중이라면 약속을 승인한 뒤 다시 시작해야 적용됩니다.

### `canary`

관리하는 디렉터리에 유인 파일을 생성하거나 상태를 검사합니다.

`immunity canary {plant,check} [DIRECTORY]`

기본값 `DIRECTORY = .`.

## 학습과 평가

[관련 안내](architecture.md) · [명령 목록으로](#cli-레퍼런스)

### `drill`

기존 사건과 변형을 엔진 내부에서 재현합니다. 원본 서버에 전송하지 않습니다.

`immunity drill [OPTIONS]`

| 옵션 | 동작과 값 |
|---|---|
| `--json` | 기계 처리용 JSON 출력 |

### `arena`

격리된 환경에서 모의 훈련을 실행합니다. 리그 학습 상태는 명시할 때만 저장합니다. 모델을 호출하면 비용이 들 수 있습니다.

`immunity arena [OPTIONS]`

다음 중 최대 하나를 선택합니다　`--remember`, `--replica-only`, `--league-last`.

| 옵션 | 동작과 값 |
|---|---|
| `--surface SURFACE` | 평가 대상 선택 · 기본값 `server` · `server`, `agent`, `exfil`, `enterprise`, `league` |
| `--remember` | 리그 모의 훈련을 이어서 실행하고 저장 |
| `--replica-only` | 추가 학습과 모델 호출 없이 복제본 판정 대조 |
| `--league-last` | 마지막 리그 훈련 보고서 조회 |
| `--red-models RED_MODELS` | 모의 리그 과제를 설계할 서로 다른 연구 프로필 수. 비용 발생 가능 · `1`, `2`, `3` |
| `--attacker ATTACKER` | 모의 훈련 방식 선택 · 기본값 `search` · `search`, `scanner`, `reader`, `swarm`, `model` |
| `--attacker-provider ATTACKER_PROVIDER` | 모의 훈련에 사용할 공급자 · 기본값 `atlas` |
| `--attacker-model ATTACKER_MODEL` | 격리된 모의 훈련에 사용할 모델 ID |
| `--writer WRITER` | 로컬 합성 또는 모델 기반 규칙 작성 선택 · 기본값 `synth` · `synth`, `model` |
| `--defender-binary DEFENDER_BINARY` | 모의 Defender용 호환 CLI 실행 파일 |
| `--defender-model DEFENDER_MODEL` | 모의 훈련에서 규칙을 제안할 모델 |
| `--early` | 모의 환경에서 관찰 기간 중 조기 제한을 시험 |
| `--source-decoy` | reader 모의 훈련용 가상 유인값 활성화 |
| `--generations GENERATIONS` | 가상 운영 일수 또는 리그 라운드 수 · 기본값 `8` |
| `--profile PROFILE` | 모의 앱이 허용할 입력 형식 범위 · 기본값 `typical` · `strict`, `typical`, `lenient` |
| `--notice NOTICE` | 검사기에 보이는 모의 활동의 비율 · 기본값 `0.5` |
| `--seed SEED` | 반복 훈련에 사용할 난수 시드 · 기본값 `1` |
| `--json` | 기계 처리용 JSON 출력 |

### `dream`

반복되는 실패와 다음 실험에 대한 권고를 확인합니다.

`immunity dream [OPTIONS]`

다음 중 최대 하나를 선택합니다　`--preview`, `--run`, `--topic`, `--months`.

| 옵션 | 동작과 값 |
|---|---|
| `--preview` | 저장하지 않고 지난 UTC 일자별 결과 평가 |
| `--run` | 일별 메모리 요약 저장 |
| `--topic TOPIC` | 한 주제의 근거 조회 · `precision`, `coverage`, `transfer`, `collection`, `recovery` |
| `--months` | 최대 5년의 월별 집계 표시 |

### `evolve`

후보 규칙을 로컬 증거와 승인한 사례로 비교합니다. 평가만 하려면 미리보기를 사용합니다.

`immunity evolve [OPTIONS]`

다음 중 최대 하나를 선택합니다　`--preview`, `--last`, `--research`, `--invent`, `--lineage`.

| 옵션 | 동작과 값 |
|---|---|
| `--preview` | 후보를 제출하지 않고 평가 |
| `--last` | 최근 실험과 세부 시험 결과 조회 |
| `--research` | 최근 오프라인 탐색 대조 결과 확인 |
| `--invent` | 지정한 연구용 모델에 다음 세대를 요청해 평가 |
| `--lineage` | 학습기 코드와 채택 이력 확인 |

### `hypotheses`

미리 등록한 예측과 후속 평가 일정을 확인합니다.

`immunity hypotheses [OPTIONS]`

다음 중 최대 하나를 선택합니다　`--show`, `--before`, `--run`.

| 옵션 | 동작과 값 |
|---|---|
| `--show ID` | 지정한 항목의 상세 기록 조회 |
| `--before BEFORE` | 이전 페이지의 커서로 조회 계속 |
| `--run` | 기한이 된 비교를 모델 없이 실행 |

### `research-library`

선택한 공개 자료의 조회를 관리합니다. 갱신 시 외부 사이트에 접속할 수 있습니다.

`immunity research-library [OPTIONS]`

다음 중 최대 하나를 선택합니다　`--enable`, `--disable`, `--refresh`, `--lookup`.

| 옵션 | 동작과 값 |
|---|---|
| `--enable` | 등록된 공개 주제 조회 허용 |
| `--disable` | 외부 자료 수집과 캐시 사용 중지 |
| `--refresh REFRESH` | 해당 주제의 갱신 대상 자료 확인 · `triage`, `context`, `workflow`, `sequence` |
| `--lookup LOOKUP` | 저장된 근거 조회 · `triage`, `context`, `workflow`, `sequence` |

### `benchmarks`

개발 자료의 집계 결과를 등록하고 예측과 이후 측정값을 대조합니다.

`immunity benchmarks [OPTIONS]`

다음 중 최대 하나를 선택합니다　`--ingest`, `--propose`, `--show`, `--results`, `--observe`.

| 옵션 | 동작과 값 |
|---|---|
| `--ingest JSON` | 개발 자료의 집계 근거 등록 |
| `--propose` | 승인된 연구 모델을 한 번 호출해 제안 요청 |
| `--show ID` | 지정한 항목의 상세 기록 조회 |
| `--results ID` | 사전 등록한 예측과 대조 결과 비교 |
| `--observe ID JSON` | 독립 측정 결과 기록 |

### `observer`

담당자가 분류한 중앙 신호를 바탕으로 검토 점수를 연구합니다. 승인된 점수는 검토에만 씁니다.

`immunity observer [OPTIONS]`

다음 중 최대 하나를 선택합니다　`--enable`, `--automatic`, `--disable`, `--cases`, `--field-report`, `--pending`, `--label`, `--start`, `--freeze`, `--request-review`, `--research`, `--brief`, `--submit`, `--assess`, `--approve`, `--discard`, `--withdraw`.

| 옵션 | 동작과 값 |
|---|---|
| `--enable` | 수동 연구용 수집 활성화 |
| `--automatic` | 예약 수집, 연구 및 한도 내 모델 호출 허용 |
| `--disable` | 수집·채점·연구 일시 중지 |
| `--cases` | 최근 서명된 신호 요약 조회 |
| `--field-report` | 저장된 예측과 기존 담당자 판정 비교 |
| `--pending` | 개별 판정 대기 중인 신호 조회 |
| `--label ID VERDICT` | 신호 한 건을 `normal` 또는 `incident`로 기록 |
| `--start` | 평가 전에 겹치지 않는 자료 집합 확보 |
| `--freeze` | 수동으로 선택한 후보 고정 |
| `--request-review` | 발송 대기열을 통해 담당자 승인 요청 |
| `--research` | 승인된 모델로 연구 한 차례 수행 |
| `--brief` | 집계된 연구 자료 내보내기 |
| `--submit JSON` | 오프라인 제안 검증 |
| `--assess` | 고정한 후보를 독립 사례로 평가 |
| `--approve PROOF` | 검토 후 참고 점수 활성화 |
| `--discard ID` | 현재 연구를 보관 처리 |
| `--withdraw PROOF` | 승인한 구성 요소의 적용 철회 |

### `workflow`

이벤트 순서와 업무 흐름 예측을 검토합니다.

`immunity workflow [OPTIONS]`

다음 중 최대 하나를 선택합니다　`--study`, `--collect`, `--metrics`, `--forget`, `--follow`, `--unfollow`, `--research`, `--assess`, `--show`, `--approve`, `--withdraw`.

| 옵션 | 동작과 값 |
|---|---|
| `--study FIT DEV TEST` | 학습·개발·평가 자료를 분리해 등록 |
| `--knowledge JSONL` | 관계 정보를 담은 로컬 JSONL 파일 사용 |
| `--tenant TENANT` | 테넌트 ID |
| `--share-symbols` | 명시한 용어와 관련 사실을 연구용 모델에 전달 |
| `--collect TENANT` | 테넌트의 완료된 업무를 대기열에 추가 |
| `--metrics TENANT` | 일별 예측 오류와 미확인 작업 표시 |
| `--forget ID` | 저장된 이력 또는 비활성 연구 삭제 |
| `--follow TENANT` | 테넌트별 반복 연구 시작 |
| `--unfollow TENANT` | 테넌트의 후속 연구 수집 중단 |
| `--research ID` | 지정한 연구 수행 |
| `--assess ID` | 고정한 후보를 독립 사례로 평가 |
| `--show ID` | 지정한 항목의 상세 기록 조회 |
| `--approve ID PROOF` | 검토용 예측만 활성화 |
| `--withdraw ID` | 승인한 구성 요소의 적용 철회 |

### `signals`

탐지 프로그램을 제안하고 독립 평가 결과를 기록한 뒤 적용 여부를 검토합니다.

`immunity signals [OPTIONS]`

다음 중 최대 하나를 선택합니다　`--ingest`, `--propose`, `--show`, `--grade`, `--observe`, `--review`, `--approve`, `--withdraw`.

| 옵션 | 동작과 값 |
|---|---|
| `--ingest JSON` | 개발 자료의 집계 근거 등록 |
| `--propose` | 승인된 연구 모델을 한 번 호출해 제안 요청 |
| `--show ID` | 지정한 항목의 상세 기록 조회 |
| `--grade ID JSON` | 개발 자료의 평가 결과 기록 |
| `--observe ID JSON` | 독립 측정 결과 기록 |
| `--review ID` | 검토 가능한 프로그램과 대조 근거 확인 |
| `--approve ID KEY PROOF` | 검증 근거를 대조하고 지정한 후보 승인 |
| `--withdraw KEY` | 승인한 구성 요소의 적용 철회 |

### `web-profile`

서비스별 HTTP 모델을 학습·검증하고 적용하거나 이전 버전으로 복구합니다.

`immunity web-profile [OPTIONS]`

다음 중 최대 하나를 선택합니다　`--prepare`, `--retrain`, `--rollback`, `--watch`, `--stage`, `--correct`, `--stop-watch`, `--refresh`, `--discard`, `--show`, `--approve`, `--withdraw`.

| 옵션 | 동작과 값 |
|---|---|
| `--prepare PREPARE` | 선택한 HTTP 프로필 후보 학습 · `contract`, `context`, `patterns`, `crossfit`, `transfer`, `history`, `guarded`, `extension` |
| `--retrain RETRAIN` | 운영 모델을 유지한 채 재학습 결과 비교 · `contract`, `context`, `patterns`, `crossfit`, `transfer`, `history`, `guarded`, `extension` |
| `--rollback PROOF` | 이전에 승인한 프로필 복구 |
| `--watch DIRECTORY` | Defender 주기마다 비공개 학습 디렉터리 확인 |
| `--stage STAGE` | 감시 디렉터리에 학습 자료 복사 · `contract`, `context`, `patterns`, `crossfit`, `transfer`, `history`, `guarded`, `extension`, `correction` |
| `--correct JSONL` | 확인된 오탐을 근거로 보정 결과 평가 |
| `--stop-watch` | 자동 평가 중단 |
| `--refresh` | 새 로컬 자료 즉시 평가 |
| `--discard PROOF` | 대기 중인 제안 폐기 |
| `--regression JSONL` | 기존 검증 자료를 원래 순서로 추가 · 반복 가능 |
| `--show ID` | 지정한 항목의 상세 기록 조회 |
| `--approve PROOF` | 검증 근거를 대조하고 지정한 후보 승인 |
| `--withdraw PROOF` | 승인한 구성 요소의 적용 철회 |
| `--study ID PROGRAM` | 지정된 연구 ID와 프로그램 사용 |
| `--train JSONL` | 신뢰할 수 있는 학습 사례 |
| `--calibrate JSONL` | 보정용으로 분리한 정상 자료 |
| `--validate JSONL` | 정답이 있는 독립 평가 요청 |

### `web-users`

가명 처리된 계정 이력을 확인하고 인증 후 사용 패턴의 변화를 검토합니다.

`immunity web-users [OPTIONS]`

다음 중 최대 하나를 선택합니다　`--show`, `--accept`, `--forget`.

| 옵션 | 동작과 값 |
|---|---|
| `--show REF` | 지정한 항목의 상세 기록 조회 |
| `--accept REF PROOF` | 검토 증거로 계정 변경 승인 |
| `--forget REF` | 저장된 이력 또는 비활성 연구 삭제 |

## 오프라인 검토

[관련 안내](README.ko.md) · [명령 목록으로](#cli-레퍼런스)

### `gaps`

기존 보안 도구의 판정과 사후 검토를 대조하고 보완 경보를 검증한다. [자료 형식과 승인 절차](gaps.ko.md)를 참고한다. 소스 트리의 기능이며 `--ai`에서만 모델에 요청한다.

```text
immunity gaps demo DIRECTORY
immunity gaps export DIRECTORY --start TIME --end TIME --tool NAME [--tool NAME ...]
immunity gaps audit DIRECTORY [--show-references]
immunity gaps propose TRAINING (--local | --ai) --out CANDIDATE
immunity gaps verify TRAINING VALIDATION --candidate CANDIDATE [--show-references] [--html REPORT]
immunity gaps shadow TRAINING VALIDATION INCOMING --candidate CANDIDATE --out QUEUE
```

### `flow-review`

종료된 시간 구간별로 네트워크 기록의 검토 순위를 비교합니다.

`immunity flow-review [OPTIONS] [INPUT]`

다음 중 최대 하나를 선택합니다　`--show-references`, `--review-sample`.

| 옵션 | 동작과 값 |
|---|---|
| `--labels LABELS` | 사후 평가에 사용할 별도 정답 자료 |
| `--timeline` | 첫 탐지와 시간순 비교 포함 |
| `--queue` | 완료된 시간당 두 건의 검토 결과 비교 |
| `--queue-from HOUR` | 대기열 평가를 시작할 Unix 시간 단위 번호. 이전 기록은 이력으로 사용 |
| `--journal JOURNAL` | 한 검토 이력의 비공개 저장 디렉터리 |
| `--show-references` | 로컬 별칭과 근거 포함 |
| `--review-sample N` | 블라인드 검토용 미분류 표본 최대 200건 · 기본값 `0` |

### `incident-review`

사건 단위로 묶인 기록의 검토 순위를 비교합니다.

`immunity incident-review [OPTIONS] [INPUT]`

| 옵션 | 동작과 값 |
|---|---|
| `--reference REFERENCE` | 빈도 추정에 쓸 별도 과거 경보 자료 |
| `--journal JOURNAL` | 한 검토 이력의 비공개 저장 디렉터리 |
| `--labels LABELS` | 사후 평가에 사용할 별도 정답 자료 |
| `--feedback FEEDBACK` | 판정 시각이 기록된 담당자 의견 |
| `--show-references` | 로컬 별칭과 근거 포함 |

### `review-cycle`

담당자의 판정이 늦게 도착하는 일별 검토 과정을 재현합니다.

`immunity review-cycle --profile PROFILE [OPTIONS] [INPUT]`

| 옵션 | 동작과 값 |
|---|---|
| `--profile PROFILE` | 검토 프로필 · **필수** · `nad-control`, `nad-authored`, `guide-control`, `guide-authored` |
| `--journal JOURNAL` | 한 검토 이력의 비공개 저장 디렉터리 |
| `--feedback FEEDBACK` | 판정 시각이 기록된 담당자 의견 |
| `--show-references` | 로컬 별칭과 근거 포함 |

### `access-review`

가명 처리한 로그인 요약에서 검토할 계정의 순위를 계산합니다.

`immunity access-review [OPTIONS] INPUT`

다음 중 최대 하나를 선택합니다　`--compare-budget`, `--compare-relations`.

| 옵션 | 동작과 값 |
|---|---|
| `--compare-budget` | 일일 검토량 30건을 세 구간에 재배분한 결과 비교 |
| `--compare-relations` | 접촉 시각 요약과 기존 계정 점수 비교 |
| `--contacts-per-account CONTACTS_PER_ACCOUNT` | 관계 비교 시 계정별 표시할 접촉 수 · `1`, `3` |
| `--markers MARKERS` | 검토량 배분 비교에 사용할 별도 훈련 표시 |
| `--show-references` | 로컬 별칭과 근거 포함 |

### `workday-review`

다섯 종류의 일별 활동 기록으로 계정 검토 순위를 계산합니다.

`immunity workday-review [OPTIONS] INPUT`

| 옵션 | 동작과 값 |
|---|---|
| `--compare-load` | 일요일까지 남은 검토량을 이월한 결과도 비교 |
| `--journal JOURNAL` | 한 검토 이력의 비공개 저장 디렉터리 |
| `--show-references` | 로컬 별칭과 근거 포함 |

## 기업 시스템 연동

[관련 안내](enterprise.ko.md) · [명령 목록으로](#cli-레퍼런스)

### `onboard`

시스템과 연동 방식을 등록하고 작업별 검사 범위를 확인합니다.

`immunity onboard [COMMAND] --help`

[하위 명령 80개 전체 보기](cli-onboard.ko.md)

### `control`

서명된 증거와 독립 승인, 현장 정책과 복구를 관리합니다.

`immunity control [--config FILE] OPERATION --help`

[하위 명령 49개 전체 보기](cli-control.ko.md)

| 옵션 | 동작과 값 |
|---|---|
| `--config FILE` | 기본 control 설정을 대체할 로컬 JSON 파일 |

---

[사용 설명서](README.ko.md) · [설치와 배포](deployment.md) · [보안 신고](../SECURITY.md)

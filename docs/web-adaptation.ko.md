# 새 서비스 적응, 계정별 장기 이력과 안전한 재학습

[실험 설계와 재현 방법](../benchmarks/external/ADAPTATION.md) · [검증 결과](../benchmarks/results/adaptation/) · [기존 웹 프로필 사용법](web-profiles.ko.md)

서비스를 처음 연결하면 기존 정책을 유지한 채 새 모델을 평가한다. 서비스가 바뀌었을 때는 현재 모델을 계속 사용하면서 바뀐 업무와 기존 업무를 함께 검증한다. 사용자별 행동 분석은 애플리케이션에서 인증한 계정을 기준으로 동작한다. 셋 모두 선택 기능이다.

```mermaid
flowchart TB
    subgraph app["애플리케이션"]
        A["인증 완료 · 테넌트와 사용자"] --> B["계정별 90일 이력"]
        B --> C["업무 · 시간대 · 요청량 변화 알림"]
        D["HTTP 요청"] --> E["현재 승인 모델"]
        E --> F["Python 또는 Rust Edge 판정"]
    end
    subgraph lab["로컬 재학습"]
        G["담당자가 준비한 업무 변경 자료"] --> H["Defender가 새 자료 확인"]
        H --> I["후보 학습"]
        I --> J["기존 검증 기록 전체 재생"]
        J --> K["새 검증 자료로 현행 모델과 비교"]
        K -->|"회귀 또는 오차단"| L["교체 거부 · 사유 기록"]
        K -->|"개선 확인"| M["승인 대기"]
    end
    C -. "담당자 검토" .-> G
    E --> K
    M -->|"승인 후 한 번에 교체"| E
    E <-->|"직전 버전 보관 · 복구"| N["이전 승인 모델"]
    classDef live fill:#e0f2fe,stroke:#0369a1,color:#0c4a6e
    classDef check fill:#fff7ed,stroke:#c2410c,color:#78350f
    classDef keep fill:#ecfdf5,stroke:#059669,color:#064e3b
    class A,B,D,E,F live
    class C,J,K,L check
    class G,H,I,M,N keep
```

## 1. 새 서비스에 적용할 모델 선택

| 방식 | 필요한 자료 | 판단에 쓰는 근거 |
|---|---|---|
| `transfer` | 현장 정상 요청과 독립 검증 자료 | 세 공개 자료에서 학습한 어휘·구조 패턴 중 현장 정상 입력과 일치하는 항목을 먼저 제거한다. |
| `crossfit` | 정상 학습·보정 요청과 독립 검증 자료 | 이전 연구 모델이 작성한 입력 표현과 수식을 사용한다. 정상 자료를 네 묶음으로 나눠 세 묶음을 학습하고 나머지를 검증하는 과정을 네 번 반복한다. |
| `guarded` | 정상 학습·보정 요청과 독립 검증 자료 | 기존 식과 새 AI 식을 따로 보정하고 둘 중 하나가 기준에 이르면 개입한다. |
| `extension` | 정상 학습·보정 요청과 독립 검증 자료 | 새 AI 식 하나만 보정해 기본 엔진에 추가한다. |
| `history` | 과거의 정상·이상 라벨이 있는 요청, 정상 보정 요청, 독립 검증 자료 | 현행 기본 방어가 놓친 유형 중 서로 다른 요청에서 반복되고 정상 자료와 겹치지 않는 조합을 찾는다. |

`transfer`와 `history`는 경로, 쿼리, 본문과 개별 입력값을 각각 읽는다. 문자의 배열과 단어의 관계를 별도로 비교하므로 서로 무관한 필드의 단서를 합쳐 판정하지 않는다. 사전에는 단어의 해시와 구조 기호가 들어간다. 추측하기 쉬운 단어의 해시는 역추정할 수 있으므로 모델과 정책 파일도 보호한다.

`crossfit`은 네 묶음에서 나온 가장 높은 정상 점수보다 1 높은 값을 기준으로 정한 뒤 전체 정상 자료를 다시 학습한다. `guarded`와 `extension`은 각 점수의 최대값에 50% 여유를 더하고 올림한 뒤 1을 더한다. [실제 모델 비교](prospective.ko.md)에서 서비스에 따라 두 방식의 추가 탐지와 오차단이 달랐다. 검증에 쓸 자료를 보기 전에 방식을 정한다. 학습량과 보정량, 별도 검증, 승인과 회귀 검사는 `crossfit`과 같다. 모두 Python과 Rust Edge에서 사용할 수 있다. 현장 판정에 외부 모델이나 API 키는 필요 없다.

### 실험에서 확인한 범위

| 평가와 후보 | 추가 탐지 | 추가 오차단 | 해석 |
|---|---:|---:|---|
| ECML, 다른 서비스의 사전 그대로 | 418 | 63 | 새 서비스에 그대로 적용하기에는 비용이 크다. |
| ECML, 정상 자료로 보정한 `transfer` | 167 | 0 | 설치 절차에서도 같은 167건을 확인했다. |
| ECML, `crossfit` | 3,315 | 1 | 기본 정책의 4,983건이 8,298건까지 늘었지만 승인 기준에 미달했다. |
| SR-BH, 대상의 과거 라벨이 없는 `transfer` | 1 | 0 | 보정만으로 탐지 범위가 충분히 넓어지지 않았다. |
| SR-BH, 과거 라벨을 사용한 `history` | 7,505 | 29 | 기존 48,111건이 55,616건까지 늘었다. 현장 승인 기준에는 미달했다. |

ECML은 이상 15,110건과 정상 10,502건, SR-BH는 이후 시점의 이상 167,413건과 정상 441,378건을 사용했다. 추가 오차단 0건은 기존 정책이 막던 정상 요청까지 모두 통과했다는 의미를 담지 않는다. ECML의 설치 절차는 경로가 `/`로 시작하지 않는 386건을 제외했다. 전체 자료 비교에는 이 사례도 포함했다.

SR-BH를 시간순으로 다시 확인했을 때, 추가 오차단 29건은 처음 6시간에 몰려 있었다. 이후 구간에서 원래 후보도 추가 오차단이 없었다. 나중 구간만 골라 재학습의 성과라고 해석할 수 없다. [모든 비교와 한계](../benchmarks/external/ADAPTATION.md)를 확인한다.

### 현장 검증과 최초 승인

[기존 입력 형식](web-profiles.ko.md#로컬에서-검증하기)을 따른다. `history`의 학습 파일에는 정상과 이상 여부를 `positive`로 표시한다. `transfer`는 정상 보정 자료만 받는다. `crossfit`은 학습과 보정 모두 정상 요청이어야 한다. 모델을 고를 때 같은 검증 자료를 반복해서 사용했다면 마지막으로 보지 않은 별도 자료에서 검증한다.

아래 명령은 선택지다. 서비스별로 별도 설치 경로를 사용하고, 검증이 끝나기 전에 실서비스의 차단 설정을 변경하지 않는다.

```sh
immunity --home "$home" web-profile --prepare transfer \
  --calibrate clean.jsonl --validate verification.jsonl
immunity --home "$home" web-profile --prepare crossfit \
  --train fit.jsonl --calibrate clean.jsonl --validate verification.jsonl
immunity --home "$home" web-profile --prepare history \
  --train labeled-history.jsonl --calibrate clean.jsonl --validate verification.jsonl
```

설치 검증은 파일별 최대 100,000행, 행당 128 KiB로 제한한다. 외부 대규모 비교는 별도 오프라인 평가기가 처리한다. 정상 보정 요청은 256건 이상, 학습이 있는 경우 학습 요청은 1,024건 이상 필요하다. `crossfit`은 서로 다른 요청 100개 이상, 각 묶음 20건 이상을 요구한다. `history`는 기존 방어가 놓친 라벨 사례가 6건 이상 있어야 한다.

`immunity --home "$home" web-profile`에서 검증 결과와 승인 대기 해시를 확인한다. 이전 학습 자료와 겹치지 않는 서로 다른 정상 요청 1,000건 이상에서 새 오차단이 한 건도 없고, 기존 방어가 놓친 서로 다른 새 이상 요청을 3건 이상 추가 탐지해야 승인할 수 있다. 충분히 검토한 뒤 `--approve PROOF`를 사용한다. `--discard PROOF`는 승인 대기 후보만 삭제한다.

## 2. 인증된 계정의 장기 행동 분석

인증 미들웨어가 사용자와 테넌트를 확인한 다음에 호출한다. 계정마다 안정적인 불투명 식별자를 전달한다. 예시의 `verified_account`는 애플리케이션의 인증 코드가 채운 서버 내부 값이다. 외부 요청 헤더, 쿠키의 문자열이나 IP 주소를 그대로 넘기지 않는다.

```python
from dynamic_immunity.adapters.asgi import ImmunityMiddleware

def identity(scope):
    account = scope.get("verified_account")
    if account is None:
        return None
    return account.tenant_id, account.subject_id

guarded = ImmunityMiddleware(app, home=home, authenticated_user=identity)
```

WSGI의 `ImmunityMiddleware`도 같은 인자를 받으며 콜백에 `environ`을 제공한다. 직접 사용하는 Python 애플리케이션은 `engine.evaluate_authenticated(event, tenant=tenant, subject=subject)`로 판정하고, 실제 처리 후 `engine.feedback(event.id, status=status)`를 호출한다. 콜백이 없거나 사용자가 인증되지 않았으면 계정 이력을 만들지 않는다. 단독 HTTP 프록시와 Rust Edge는 인증 계정을 추측하지 않는다.

- 테넌트와 계정은 설치별 비밀 키로 HMAC 처리한다. 계정별 작업은 메서드, 경로 템플릿, 필드 이름을 요약해 따로 HMAC 처리한다. 계정 이력에는 사용자 이름, URL, 입력값, IP를 저장하지 않는다. 일반 사건 로그는 별도 보존 정책을 따른다.
- 정상 판정 후 같은 UTC 날짜에 실제 2xx 응답을 확인한 기록을 학습한다. 정상적인 활동이 있었던 서로 다른 7일을 채운 뒤, 다음 요청부터 과거 3일 이상 등장한 업무와 2일 이상 관찰된 6시간 단위 시간대를 기준으로 삼는다. 일일 요청량 기준은 20건과 과거 정상 일일 최대 건수의 세 배 중 큰 값이다.
- 새 업무, 평소와 다른 활동 시간, 요청량 증가를 태그와 알림으로 남긴다. 이 신호 자체는 접근을 차단하거나 기존 거부를 해제하지 않는다. 새 업무는 성공한 날이 3일 이상이어도 담당자가 승인해야 기존 기준에 포함된다.
- 일별 기록은 90일, 한 계정의 하루 작업 종류는 64개로 제한한다. 승인된 기준은 계정이 유지되는 동안 보관한다. 90일간 활동이 없는 계정은 정리한다. 저장 한도는 50,000계정이다. 계정용 키 `immunity.db.users-key`를 DB와 함께 보호한다. 이 키가 없으면 기존 참조를 복원할 수 없다.

```sh
immunity --home "$home" web-users
immunity --home "$home" web-users --show REF
immunity --home "$home" web-users --accept REF PROOF
immunity --home "$home" web-users --forget REF
```

신뢰하는 운영 코드에서 `web_users.reference(engine, tenant, subject)`로 계정 참조를, `web_users.action_reference(engine, ref, event.view)`로 작업 참조를 대조할 수 있다. `--accept`는 행동 기준에만 영향을 준다. `--forget`은 해당 계정의 집계와 기준을 삭제한다. 이전에 기록된 알림은 별도다.

## 3. 기존 보호를 유지하면서 업무 변경 학습

최초 승인 때 사용한 검증 파일을 보존한다. 새 버전을 학습할 때마다 이전의 모든 검증 파일을 최초 승인 순서대로 `--regression`에 한 번씩 지정한다. 이전 파일은 행의 내용과 순서까지 검사한다. 이 기능이 나오기 전에 승인한 모델에는 파일 해시가 없어 처음 한 번은 기존 표본 수와 판정 결과 집계를 대조한다. 이 경우 운영자가 원본 출처를 직접 확인해야 한다.

```sh
immunity --home "$home" web-profile --retrain contract \
  --train fit-v2.jsonl --calibrate cal-v2.jsonl --validate verify-v2.jsonl \
  --regression verify-v1.jsonl
immunity --home "$home" web-profile
immunity --home "$home" web-profile --approve NEW_PROOF
```

현재 모델과 후보를 같은 요청으로 평가한다. 이전에 막던 이상 사례를 하나라도 놓치면 거부한다. 이전 검증 자료에 추가 오차단이 없어야 하고, 새 자료의 최초 승인 조건도 통과해야 한다. 현행 모델보다 업무를 더 복구하거나 이상 요청을 더 찾아야 한다. 검증 후 정책 버전이 달라진 경우 다시 평가한다. 새 모델이 승인되기 전에는 기존 모델을 계속 적용한다.

승인 시 SQLite 트랜잭션에서 활성 버전을 교체한다. 각 실행 프로세스는 다음 정책 갱신 시 반영한다. 직전 승인본을 한 세대 보관한다. 복구에는 **지금 활성화된 모델의 해시**를 쓴다.

```sh
immunity --home "$home" web-profile --rollback NEW_PROOF
```

`--withdraw PROOF`는 현재 모델을 제거한다. 직전 버전으로 돌아가려는 경우에는 `--rollback`을 사용한다.

## 4. 릴리스 절차에 자동 검증 연결

Defender를 실행하고 버전 관리 밖의 비공개 디렉터리를 지정한다. 담당자가 검토한 자료만 게시하도록 디렉터리 쓰기 권한을 제한한다. 아래 예시는 초기 모델이 이미 설치된 서비스에서 다음 버전을 준비하는 경우다.

```sh
mkdir -m 700 "$private_inbox"
immunity --home "$home" web-profile --watch "$private_inbox"
immunity --home "$home" web-profile --stage contract \
  --train fit-v2.jsonl --calibrate cal-v2.jsonl --validate verify-v2.jsonl \
  --regression verify-v1.jsonl
```

`--stage`는 원본 자료를 지정 폴더에 복사하고 `ready.json`을 마지막에 교체한다. 이 폴더에는 민감한 입력이 남을 수 있다. 저장소에 추가하지 말고 접근 권한과 보관 기간을 관리한다. 자료 묶음의 전체 크기는 최대 256 MiB다. 파일 내용 해시는 변경을 감지하지만 게시자의 신원을 인증하지 않는다.

Defender는 다음 `cycle`에서 새 묶음의 내용 해시와 현재 승인본을 확인하고 학습·회귀 검사를 진행한다. 같은 자료와 정책을 다시 채점하지 않는다. 다른 승인 대기 후보를 덮어쓰지 않는다. 담당자에게는 기존 알림 경로로 검토 필요성을 안내한다. 자동 승인은 제공하지 않는다.

```sh
immunity --home "$home" web-profile --refresh
immunity --home "$home" web-profile --stop-watch
```

`--refresh`는 즉시 확인한다. `--stop-watch`는 감시를 해제하고 진행 중인 작업의 결과 등록을 막는다. 이미 배포된 정책은 유지된다. 같은 업무가 반복됐다는 이유만으로 그 요청을 정상 학습 자료에 넣지 않는다.

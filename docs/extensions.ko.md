# 제품 연동을 확장하는 방법

[기본 등록](connectors.ko.md) · [승인과 시범 배포](onboarding.ko.md) · [영문 운영 요약](extensions.md) · [실험 프로그램](../scripts/extension_lab.py) · [검증 기록](../benchmarks/results/extension-lab.json)

새 제품이 제공하는 인터페이스를 먼저 확인한다. 서비스 운영자가 승인한 문서와 사례를 사용한다. 엔진이 주소를 탐색하거나 다른 제품의 세션을 가져오지 않는다.

| 제공되는 인터페이스 | 사용할 경로 | 범위 |
|---|---|---|
| OpenAPI 3 JSON | `onboard wizard --openapi` | 경로 변수, 쿼리, 본문, 커서 페이지, 인증 갱신 |
| Git 수신 서버 | `--plugin git-receive` | 브랜치와 태그의 변경을 반영하기 전 검사 |
| Gerrit Hooks | `--plugin gerrit-review` | 동기식 `ref-update` 또는 `commit-received` 인자 해석 |
| Jenkins | `--plugin jenkins-deploy` | 신뢰된 공유 라이브러리에서 배포 전 검사 |
| Linux 파일 | `--plugin linux-open` | 지정한 일반 파일 하나의 열기 권한을 커널에서 검사 |
| Linux 모듈 | `onboard driver`, `onboard monitor` | 로드·해제 감시, 이벤트 유실 및 목록 밖 모듈 경보 |
| 자체 바이너리 연동 | `kind: framed` | 지정한 형식으로 클라이언트와 제품 측 브리지 생성 |
| 독자적인 앱의 실행 전 훅 | `kind: hook` | 자체 작업 이름별 검사 메서드 생성 |

## 1. 바로 재현하기

저장소 루트에서 Python 3.10 이상으로 `python -m pip install -e .`를 실행한 뒤 다음과 같이 시험한다. 마지막 명령은 POSIX 환경, Git, 서명을 지원하는 OpenSSH가 필요하다.

```bash
immunity onboard plugins
immunity --home .immunity/demo onboard wizard .immunity/vault \
  --non-interactive --example --plugin sample-vault --register
immunity onboard plugins .immunity/vault/plugin.json
python scripts/extension_lab.py
```

첫 등록은 합성 표본과 로컬 생성기를 사용한다. `sdk/product.py`에는 제품별 클라이언트와 브리지 메서드가 들어 있다. 관찰용으로 생성한 설정은 활성 작업을 실행할 수 없다. 마지막 실험은 별도의 임시 홈에서 실험용 키와 합성 승인, 가속한 관찰 시계를 사용한다. 실제 로컬 Git 푸시와 바이너리 TCP 통신, Gerrit·Jenkins 호출 형식, Linux 파일 정책에 전달할 주체 분류를 확인한다. CI의 별도 QEMU 시험이 Linux 커널에서 장치와 파일 열기를 확인한다. Gerrit 서버와 Jenkins 컨트롤러 전체를 설치하는 시험은 포함하지 않는다.

## 2. 플러그인 등록과 신뢰 경계

[OpenClaw의 플러그인 구조](https://docs.openclaw.ai/plugins/architecture)를 참고했다. 로컬에서 확인한 [선언 레지스트리](https://github.com/openclaw/openclaw/blob/7f94d6aa57fc72a68b483cf82a5c3e23a58040c3/src/plugins/manifest-registry.ts), [기능별 활성화 계획](https://github.com/openclaw/openclaw/blob/7f94d6aa57fc72a68b483cf82a5c3e23a58040c3/src/plugins/activation-planner.ts), [GitHub 플러그인 선언](https://github.com/openclaw/openclaw/blob/7f94d6aa57fc72a68b483cf82a5c3e23a58040c3/extensions/github/openclaw.plugin.json)이 설계 근거다. 런타임 코드는 독립적으로 구현했다. OpenClaw 패키지와 코드의 호환성을 전제로 하지 않는다.

```bash
immunity onboard plugins plugin.json
immunity onboard plugin-install plugin.json private-registry --sha256 REVIEWED_DIGEST
immunity onboard plugins private-registry
immunity --home DESIGN_HOME onboard wizard NEW_DIR --non-interactive \
  --tenant example --system vault --training reviewed.json \
  --plugin private-registry/sample-vault/1.0.0/plugin.json --sha256 REVIEWED_DIGEST --register
```

- 파일의 필드, 사용권, 출처와 대상 작업을 검토한다. 해시는 이 프로젝트가 JSON 키를 정렬해 직렬화한 결과의 SHA-256이다. 별도 신뢰 경로에서 전달받은 값과 대조한다. 발행자의 신원을 단독으로 증명하지는 않는다.
- 외부 선언은 데이터만 허용한다. Python 모듈, 명령, 내려받기 주소, 실행 파일을 지정할 수 없다. 네이티브 플러그인 ID는 예약돼 있다. 설치 디렉터리의 ID와 버전은 불변이며, 새 버전은 별도 검토한다. 목록 명령은 설치 상태만 확인한다. 실제 적용 여부는 노드별 `onboard status`로 확인한다.
- 생성된 `spec.json`에는 선언 전체와 다이제스트가 포함된다. 실제 적용 시 이 내용을 검토하고 `gate` 모드, 작업 범위, 공개키를 포함한 최종 [운영 계약](onboarding.ko.md#4-독립-검증과-관리자-승인)에 넣는다. `onboard prepare intent.json roles`는 이 계약에 맞는 SDK도 생성한다. 운영자 승인과 별도 서명, 시범 배포를 모두 거친다. 단순 설치가 차단 권한을 주지 않는다.
- 계약이 바뀌면 어댑터와 SDK를 함께 다시 검증한다. 기존 운영 계약과 겹치지 않는 시스템 ID를 사용한다. 토큰, 제품 로그, 서비스 키와 개인키는 패키지에 넣지 않는다.

## 3. 제품용 OAuth 2.0

대상은 운영자가 등록하고 공급자가 허가한 **업무 제품의 OAuth 클라이언트**다. 최초 로그인과 사용자 동의는 제품의 공식 인증 절차에서 수행하고 해당 클라이언트에 발급된 갱신 토큰을 준비한다. 모델 CLI의 로그인 파일, 개인용 구독 토큰, 브라우저 쿠키를 넣지 않는다.

OpenAPI의 `oauth2` 보안 스키마에서 `flows.authorizationCode.tokenUrl` 또는 `refreshUrl`과 명시적인 작업별 범위를 읽는다. 리더와 서비스에 서로 다른 프로필을 사용한다. 프로필마다 같은 제품·계약·역할·리소스 주소를 고정한다. 서비스의 각 작업은 한 인증 스키마에 속해야 한다. 요청 범위는 해당 역할이 등록한 작업에 필요한 범위의 합집합이다.

```bash
immunity onboard oauth-init spec.json "$HOME/.config/di-grants/ledger-reader" \
  --role reader --origin https://ledger.example.org \
  --token-url https://login.example.org/oauth/token --client-id ledger-reader \
  --refresh-env DI_PRODUCT_LEDGER_REFRESH --secret-env DI_PRODUCT_LEDGER_CLIENT_SECRET
immunity onboard oauth-status "$HOME/.config/di-grants/ledger-reader"
immunity onboard pull spec.json private-inbox --origin https://ledger.example.org \
  --oauth "$HOME/.config/di-grants/ledger-reader"
```

프로필 디렉터리는 Git 밖의 새 경로로 정한다. `DI_PRODUCT_*`에는 키 이름만 전달하고 값은 별도 비밀 관리 도구에서 주입한다. `--secret-env`는 기밀 클라이언트의 HTTP Basic 인증에 필요하다. 공개 클라이언트는 생략한다. 초기화 후 갱신용 환경변수를 제거하고, 클라이언트 비밀은 갱신 시 계속 공급한다. `--role service`로 만든 경로는 앱의 `Product(..., service_oauth=private_dir, gate_env="DI_SITE_CLIENT", port=9192, authorize=...)`에 준다.

**저장되는 정보**는 갱신 토큰과 일시적인 액세스 토큰을 포함한다. POSIX는 소유자 전용 디렉터리와 파일 권한을 사용하며 파일 내용은 암호화하지 않는다. 암호화된 전용 볼륨을 이용하고 계정과 백업 권한을 제한한다. Windows에서는 사용자별 DPAPI로 보호하며 접근 제어가 적용된 전용 디렉터리를 사용한다. `oauth-status`에는 상태·만료시각·세대만 나온다.

[OpenClaw의 갱신 큐](https://github.com/openclaw/openclaw/blob/7f94d6aa57fc72a68b483cf82a5c3e23a58040c3/src/agents/auth-profiles/oauth-refresh-queue.ts)와 [결과 재검증](https://github.com/openclaw/openclaw/blob/7f94d6aa57fc72a68b483cf82a5c3e23a58040c3/src/agents/auth-profiles/oauth-manager.ts)을 참고했다. 같은 로컬 프로필의 요청은 잠금 안에서 현재 세대를 다시 확인한다. [OAuth 갱신 규칙](https://www.rfc-editor.org/rfc/rfc6749.html#section-6)에 따라 새 토큰이 발급되면 교체한다. 이미 갱신된 세대는 과거 요청의 401 응답에 영향을 받지 않는다. 조회는 401 이후 최대 한 번 재시도하고, 변경 작업은 재전송하지 않는다. 전송 중단·권한 변경·유효성 실패로 `refreshing` 또는 `reauthorize`가 지속되면 기존 토큰을 다시 사용하지 말고 공급자에게 상태를 확인한 후 새 프로필로 재승인한다. 여러 서버가 같은 갱신 토큰을 복제해서 사용하면 안 된다. [OAuth 보안 권고](https://www.rfc-editor.org/rfc/rfc9700.html#section-4.14)

## 4. 동적 API와 커서 수집

경로·쿼리 변수를 명세에 선언한다. 허용하는 값은 단일 문자열·정수·불리언이다. 경로 변수는 한 구간만 허용한다. 권한 검사에 제출한 데이터에서 경로와 본문을 준비한다. 임의 대상 주소나 헤더를 입력에 넣지 않는다.

```python
ledger.call_exportReport(actor, {
    "path": {"account": "north"},
    "params": {"limit": 7, "signed": True},
    "data": {"report": {"range": "own", "approval": "approved"}}
})
```

매개변수가 있는 GET은 `path`와 `params`만 전달한다. POST·PUT·PATCH는 `data`까지 포함한다. 같은 구조를 훈련 표본의 `request.body`에 사용한다. 변수 없는 기존 작업은 예전처럼 본문만 전달한다. 감사용 GET에 선택적인 문자열 쿼리 `cursor`가 있고 응답에 `next`가 있으면 다음 설정을 `spec.integration.pagination`에 넣는다.

```json
{"cursor":"cursor","next":"next","max_pages":8}
```

처음 요청할 매개변수는 `pull --parameters file.json`으로 전달한다. 응답의 커서는 다음 요청의 값으로만 사용한다. 페이지 순환, 페이지 상한 초과, 512건 또는 2MiB 초과는 전체 묶음을 보류한다. [실행 가능한 테스트](../tests/test_product_oauth.py)에 로컬 인증 서버, 두 프로세스의 동시 수집, 회전·재전송 사례가 있다.

## 5. 독자적인 프로토콜과 브리지

`sample-vault` 예제의 `plugin.json`은 작업 코드, 동기화 바이트, 바이트 순서, 길이 필드, 요청과 응답 필드를 기술한다. [선언 예시](../src/dynamic_immunity/demo/extensions.py)와 [코덱](../src/dynamic_immunity/onboarding/wire.py)을 함께 확인한다. `u8`, `u16`, `u32`, `u64`, `bool`, UTF-8 `text`, 바이트열 `hex`를 조합할 수 있다.

```python
from sdk.product import Product

vault = Product("tls://vault.example.org:9443", read_env="VAULT_READER",
                service_env="VAULT_SERVICE", gate_env="DI_SITE_CLIENT",
                port=9192, authorize=application_authorizes)
events = vault.collect_changes()
result = vault.call_exportBatch(actor, {"scope":"own","approved":True,"size":12})
```

호출자는 선언된 작업에 대한 내부 인가와 서명된 현장 판정을 거친다. 반대편에서 `VendorBridge.handle_exportBatch(connection, store, "VAULT_SERVICE", handler)`를 사용한다. 운영자가 제공하는 TLS 연결, 내구성 있는 전용 `Store` 및 제품 SDK 함수가 필요하다. 예제의 TCP 평문은 127.0.0.1에서만 동작한다. 프레임은 양방향 구분·계약·작업·난수·시각과 HMAC에 묶인다. 브리지는 유효기간 내 중복 요청을 거부한다. 키는 역할별로 분리하고 재시도와 장애 복구 시 제품 자체의 멱등성도 확인한다.

생성되는 코드에는 고정된 인증 프레임 규격이 있다. 기존 장비와 규격이 다르면 장비의 공식 SDK를 보유한 쪽에 브리지를 둔다. 임의의 비공개 프로토콜을 역분석하거나 무단으로 호출하지 않는다. [합성 프레임의 모델 작성 결과](../benchmarks/results/framed-author.json)는 실제 모델이 필드 대응을 작성한 뒤 별도 16건을 재생한 기록이다.

## 6. 실행 전 훅과 Linux

운영자가 신뢰하는 경로에 키를 별도로 설정하고 생성된 파일을 검토한 뒤 제품에 연결한다. 네이티브 훅은 `DI_SITE_PORT`, `DI_SITE_CLIENT`가 필요하다. 누락된 값, 잘못된 입력, 승인되지 않은 배포, 판정 서비스 장애는 거부된다.

- [Git](https://git-scm.com/docs/githooks#pre-receive)은 SDK 폴더의 `pre-receive`를 서버 측 훅으로 지정한다. 인증을 담당하는 서버가 `DI_GIT_ACTOR`를 설정해야 한다. 푸시 옵션으로 ID를 받지 않는다. 어느 참조 하나라도 거부되면 전체 푸시를 거부한다. 기존 훅을 제거하지 않고 기존 정책과 함께 검사한다.
- [Gerrit](https://gerrit.googlesource.com/plugins/hooks/+/refs/heads/master/src/main/resources/Documentation/hooks.md)은 Hooks 플러그인의 동기식 `ref-update` 인터페이스에 연결한다. `commit-received` 형식도 해석한다. 서버가 제공하는 업로더 계정과 변경 유형을 사용한다.
- [Jenkins](https://www.jenkins.io/doc/book/pipeline/shared-libraries/)는 신뢰된 공유 라이브러리에 `vars/diDeploy.groovy`를 넣고 관리자 소유의 `/opt/dynamic-immunity/hooks/di-jenkins` 및 같은 디렉터리의 `product.py`를 사용한다. [Credentials Binding](https://www.jenkins.io/doc/pipeline/steps/credentials-binding/)으로 검사할 때만 키를 연결한다. `DI_JENKINS_ACTOR`, `DI_DEPLOY_ENV`, `DI_CHANGE_APPROVED`는 신뢰된 배포 관리자가 설정한다. 수정 가능한 빌드 스크립트가 권한 값을 선택하거나 검사를 건너뛰지 못하도록 권한을 분리한다.
- Linux 전용 `di-file-gate`는 [fanotify 권한 이벤트](https://man7.org/linux/man-pages/man7/fanotify.7.html)를 이용한다. 관리자에게 허가된 격리 환경에서 하나의 일반 파일 경로, `--tier restricted` 또는 `ordinary`와 여러 `--trusted-uid`를 지정할 수 있다. 주체의 UID를 확인하고 현장 검사에 실패하면 열기 요청을 거부한다. 커널 권한이 필요하다. 프로그램이 가동 중인 동안 **해당 inode의 새 열기 요청만** 대상으로 한다. 프로세스 종료, 파일 교체, 기존 열린 핸들, 커널이 보고하지 않는 접근은 별도 통제가 필요하다. 필수 시스템 파일에 적용하지 않고 기본 접근 제어를 유지한다.
- [별도 Linux 드라이버](../drivers/linux/README.md)는 `onboard driver`로 빌드 프로젝트를 생성하고 `onboard monitor`로 로드·해제 신호를 수집한다. 원본과 라이선스 다이제스트를 확인한다. 운영 커널에 자동으로 설치하거나 서명 제한을 해제하지 않는다. [Linux 모듈 서명 정책](https://docs.kernel.org/admin-guide/module-signing.html)을 따른다.

## 약관 및 배포

이 구현은 공급자의 인증과 권한을 대신 부여하지 않는다. 제품 소유자가 허용한 연동과 계약 범위에서 사용해야 하며 제품별 계약·지역·요금제·데이터 처리 조건은 도입 전에 확인한다. [Anthropic 정책](https://code.claude.com/docs/en/legal-and-compliance)에 맞춰 자동 Claude Code 호출에는 `IMMUNITY_CLAUDE_CLI_API_KEY`와 `--bare`를 사용한다. Anthropic SDK는 `ANTHROPIC_API_KEY`를 요구한다. [Codex 비대화형 사용](https://developers.openai.com/codex/noninteractive/)과 [Antigravity 약관](https://antigravity.google/terms/)을 참고해 공식 CLI의 지원되는 호출 경로만 사용한다. 개인 세션을 추출하거나 구독을 묶어 제공하지 않는다.

[OpenClaw 라이선스](https://github.com/openclaw/openclaw/blob/7f94d6aa57fc72a68b483cf82a5c3e23a58040c3/LICENSE)는 MIT다. 소스 구조를 참고했으며 런타임 종속성과 코드 복제는 없다. 본체는 Apache-2.0이며 `drivers/linux`는 별도 [GPL-2.0-only](../drivers/linux/COPYING)다. 빌드된 모듈과 운영 자격 증명은 배포물에 포함하지 않는다.

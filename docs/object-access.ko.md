# 객체 권한 검사와 이미 발급된 자격증명 회수

[기업용 제어 노드](enterprise.ko.md) · [English](object-access.md) · [권한 검사](../tests/test_object_access.py) · [회수 검증](../tests/test_credential_response.py)

주문, 데이터베이스 레코드, 클라우드 문서, 에이전트의 도구가 다루는 파일을 실행 직전에 검사한다. 소유자와 해당 작업을 위임받은 사람만 기존 업무 권한 검사로 넘어간다. 기존 차단·격리, 백업 불변성, 별도 복구 승인은 계속 적용된다. 이 기능은 명시적으로 연결한 노드와 작업에만 적용된다.

| 환경 | 신뢰할 정보 | 설치 위치 |
|---|---|---|
| 소스 수정 가능 | 인증된 세션, 실제 업무 트랜잭션의 객체 관계와 발급처 조회 | 앱 내부의 `Source`와 `Node.check` |
| 소스 수정 불가 | 인증된 게이트웨이·제품 훅, 발급처가 직접 사용하는 SQLite 권한 원장 | 서명된 로컬 검사 또는 실행 직전 CLI 훅 |
| 감사 로그만 제공 | 미승인 접근 의심을 조사할 단서 | 실행 전 거부나 실제 자격증명 폐기를 보장할 수 없음 |

## 무엇을 연결해야 하는가

전용 노드와 홈을 준비한다. 기존 제어 노드의 `tenant`, `node`, `audience`, `canary`, `identity_env`, 역할별 공개키 `keys`, `targets`를 사용한다. `node`와 `audience`는 같아야 한다. 다음은 현장 설정에 추가할 예시다. 작업 이름은 등록한 서비스에서 하나의 의미만 가져야 한다.

```json
{
  "object_access": {
    "mode": "gateway",
    "system": "orders",
    "issuer": "staff",
    "revision": 1,
    "directory": "/srv/orders/issuer.sqlite",
    "actions": {
      "web.request": ["view"],
      "database.read": ["query"],
      "cloud.write": ["edit"],
      "agent.tool": ["retrieve"]
    }
  }
}
```

각 대상은 노드의 `targets`에도 넣는다. `control serve`에서는 해당 대상만 허용한 별도 클라이언트 키를 등록한다. 서비스가 신뢰하는 인증 결과에서 사용자와 자격증명 참조를 가져온다. 요청자가 보낸 소유자, 임의 헤더, 모델 출력, 토큰 원문은 입력에 넣지 않는다. `resource`는 종류와 불변 식별자를 포함한다. 같은 문자열이 서로 다른 객체에 재사용되면 안 된다. 다음은 인증된 훅이 제공하는 단일 작업이다.

```json
{"tenant":"local","system":"orders","target":"database.read","action":"query","resource":"order:628","actor":"customer-a","credential":"ticket-a"}
```

`credential`은 발급처가 부여하는 공개 가능한 참조 ID다. 호스트나 세션이 주체인 기존 작업은 인증된 `asset`이나 `session`도 요구한다. 참조가 없거나 만료된 경우, 권한 정보가 없거나 중복된 경우, 원장을 읽지 못한 경우에는 거부한다. 여러 객체를 다루면 같은 일관된 권한 상태에서 모두 확인한다. 기존 업무 권한 검사와 실제 실행을 동일한 대상에 묶고 실행 직전에 재확인한다.

## 소스를 수정할 수 있는 경우

`mode`를 `source`로 바꾸고 `directory` 대신 검토한 연동 모듈의 `source_sha256`을 설정한다. 프로세스 시작 시 모듈 파일의 지문을 비교한다. 애플리케이션 자체에서 주입하는 함수만 사용한다. 설정으로 코드를 불러오지 않는다.

```python
from dynamic_immunity.control.object_access import Source
from dynamic_immunity.control.node import Node
from dynamic_immunity.control import credential_response as response

authority = Source(integration_file, read_issuance, read_object_grant)
site = Node(store, settings, clock, authority=authority)
# 인증·권한 검사와 객체 읽기를 같은 업무 트랜잭션에서 수행한다.
if site.check(context)["decision"] != "pass":
    raise PermissionError("object access denied")
```

- `integration_file`은 `Path`다. `read_issuance(tenant, system, issuer, ref)`와 `read_object_grant(tenant, system, target, resource, action)`는 아래 원장 열과 동일한 딕셔너리를 반환한다. `delegates`는 문자열 목록이다.
- 별도 회수 작업자에게만 네 번째 인자 `revoke_if_current(record, deadline, clock)`를 제공한다. 발급처에서 현재 행 전체와 만료 시각을 원자적으로 비교한 뒤 그 한 건만 폐기한다. 재조회는 새 트랜잭션에서 한다.
- 독립 검증자는 `response.validate_access(site.objects, cases, validation_key)`로 검증한다. 회수할 때는 감시자의 `witness(access, evidence, witness_key)`와 검증자의 `validate_credential(access, alert, ref, validation_key)`를 사용한다.
- 두 작업 모두 `request(access, packet, box)`로 승인함에 올리고 관리자가 결정한다. 관리자는 별도로 검토한 지문을 `approve(access, packet, box, ticket, expected_digest, approval_key)`에 전달해 서명한다. 실행 작업자는 `apply(access, signed, box)`를 호출한다. 폐기에만 `ref=...`를 추가한다. 여기서 `access`는 `site.objects`, `box`는 노드와 같은 저장소의 Outbox다. 각 서명 키는 해당 역할에서만 사용한다.

## 소스 없이 기존 제품 훅을 쓰는 경우

원본 시스템이 실제로 조회하는 SQLite 테이블이나 조회용 뷰가 다음 필드를 노출해야 한다. 기존 제품의 권한 원장이 다른 형식이라면 별도 연동이 필요하다. 복사본에 표시한 폐기는 원래 발급처에 적용되지 않는다.

| 이름 | 필요한 열 |
|---|---|
| `di_object_grants` | `tenant, system, target, resource, action, owner, delegates, expires` |
| `di_credentials` | `tenant, system, issuer, ref, actor, issued, expires, state` |

권한은 작업별 한 행이며 `delegates`에는 JSON 문자열 배열을 둔다. 발급 내역은 조직·서비스·발급처·참조별 한 행이다. `issued`와 `expires`는 정수 유닉스 초다. 발급 건은 고유해야 하며 재발급 시 새 참조를 사용한다. `active`만 허용한다. 쓰기 작업자는 실제 발급 테이블의 한 행을 조건부 갱신하고 다른 연결에서 `revoked`를 확인한다. 읽기 전용 뷰만 연결한 경우 회수 기능을 사용하지 않는다.

아래 예시는 역할별 절차다. 전용 위치에 설정·증거·서명 파일을 보관한다. 개인키와 발급처 쓰기 권한을 같은 에이전트에 주지 않는다. 승인 전에는 보호 대상으로 설정한 작업을 거부하므로 격리된 노드에서 준비 후 트래픽을 연결한다.

```bash
# 독립 검증자
immunity --home "$HOME_DI" control --config site.json object-validate cases.json "$VALIDATION_KEY" > packet.json
# 승인함 요청과 관리자 검토
immunity --home "$HOME_DI" control --config site.json object-request packet.json
immunity --home "$HOME_DI" approvals show "$TICKET"
immunity --home "$HOME_DI" approvals approve "$TICKET" --by "$ADMIN"
immunity --home "$HOME_DI" control --config site.json object-approve packet.json "$TICKET" "$APPROVAL_KEY" --digest "$DIGEST" > signed.json
# 현장 작업자
immunity --home "$HOME_DI" control --config site.json object-apply signed.json
immunity --home "$HOME_DI" control --config site.json object-check < operation.json
```

`cases.json`은 독립 검증자가 준비한 `{"context": 작업, "expected": "pass" 또는 "deny"}` 행의 배열이다. 모든 대상·작업 조합에 대해 실제 같은 객체에 접근하는 서로 다른 두 사람의 허용·거부 사례가 필요하다. 각 사람은 유효한 별도 자격을 갖춰야 한다. `object-request` 결과의 승인 번호와 검토한 패킷 지문을 사용한다. 등록 승인 유효 시간은 1시간이다. 설치된 설정을 교체할 때는 새 홈에서 재검증·승인하고 기존 격리 상태가 현장에서 유지되는지 확인한 후 전환한다.

`object-check`는 종료 코드 0과 `pass`를 모두 확인한 경우에만 기존 인가 절차로 진행한다. 로컬 HTTP 게이트웨이는 `control serve --port`와 `control.client.permits_object`를 사용한다. 단순 헤더나 기존 OPA 내보내기로 보호 대상을 허용하지 않는다.

## 기발급 자격증명 회수

객체 접근 거부만으로 탈취를 확정하지 않는다. 감시자는 독립적으로 확인한 발급처 사건만 증명한다. 입력에는 `tenant, system, issuer, actor, ref, issued, observed, event, verdict`를 넣는다. `observed`는 실제 확인한 시각, `event`는 사건 참조, `verdict`는 `compromised`다. `ref.json`에는 `{"ref":"ticket-a"}`처럼 참조만 둔다.

```bash
immunity --home "$HOME_DI" control --config site.json credential-witness "$WITNESS_KEY" < finding.json > alert.json
immunity --home "$HOME_DI" control --config site.json credential-validate alert.json "$VALIDATION_KEY" < ref.json > packet.json
# 위의 object-request → 관리자 검토·결정 → object-approve를 새 패킷으로 다시 수행한다.
immunity --home "$HOME_DI" control --config site.json object-apply signed.json < ref.json
immunity --home "$HOME_DI" control --config site.json object-status
immunity --home "$HOME_DI" control --config site.json credential-reconcile "$TICKET" < ref.json
```

증거 확인 후 15분과 자격 만료 중 먼저 도래하는 시점까지만 실행할 수 있다. 승인과 재확인 후 해당 발급 건을 먼저 격리하고 쓰기를 한 번 시도한다. `executing`이나 `unconfirmed`로 남으면 읽기 전용 재조회로 확인한다. 응답이 없거나 결과가 불명확해도 다시 폐기하지 않는다. 문제 발급 건은 격리를 유지한다. 정상 복구가 필요하면 발급처에서 별도 승인으로 새 자격을 발급한다. 계정 일괄 정지, 자동 재발급, 다른 서비스의 기존 세션 종료는 포함하지 않는다. 세션 단위 조치는 [세션 대응](sessions.ko.md)을 참고한다.

권한 기준은 [OWASP 객체별 인가](https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/), 회수와 유효기간은 [OWASP 비밀정보 관리](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html)를 참고했다. 검증 범위는 합성 업무와 격리된 로컬 발급처다.

# 장기 잠복 침투의 징후와 현장 보호

[English](persistence.md) · [경보 승인](adapt.ko.md) · [독립 검증과 현장 배포](enterprise.ko.md) · [제어 명령](cli-control.ko.md)

계정에 새 인증 수단이 등록되고 수개월이 지나서야 민감한 조회가 발생할 수 있다. 운영자는 **시간 순서**, **승인한 기준에서 벗어난 현재 상태**, **지금 발생한 행동**을 구분해 확인한다. 각 기능은 별도로 켠다.

| 관찰 | 입력 | 할 수 있는 일 |
|---|---|---|
| 중앙 사건 연결 | 서로 다른 출처·영역·신뢰 구역에서 인증한 계정 신호 | 같은 조직과 계정의 활동을 묶고 검토 요청 |
| 장기 보완 경보 | 기존 제품의 판정과 별도 사후 판정 | AI 또는 로컬 규칙을 검증하고 승인받은 뒤 미검토 활동을 알림 |
| 상태 대조 | 관리자가 고정한 기준 목록과 독립 수집기가 서명한 현재 목록 | 활동이 없어도 추가·변경·누락된 항목을 알림 |
| 현장 제한 | 반복 확인된 추가 접근 수단과 다른 구역의 최신 신호 | 별도 서명과 승인을 마친 정책의 대상 작업만 정해진 시간 동안 제한 |

## 격리 예제

현재 소스에서 `python -m pip install .`로 설치한다. 새 디렉터리를 사용한다. 아래 명령의 `ID`는 매번 `learn`이 돌려준 이번 회차의 승인 번호로 바꾼다. 예제의 승인 명령은 모의 홈 전용이다.

```sh
immunity adapt demo history-lab --mode runtime --long-term
immunity --home history-lab adapt learn reports
immunity --home history-lab approvals show ID
immunity --home history-lab adapt scan reports
immunity --home history-lab approvals approve ID --by lab-admin
immunity --home history-lab adapt scan reports
immunity --home history-lab adapt status reports
```

1일차 인증 위험, 12일차 클라우드 정책 신호, 35일차 호스트 활동, 60일차 대량 조회가 있다. 합성 평가에는 조회 30일 뒤의 통신도 들어 있다. 승인한 규칙이 그 통신을 보지 않고 조회 시점에 경보할 수 있는지 확인한다. 경보 전용 운영 예제에는 뒤의 통신을 넣지 않았다.

첫 승인 전 경보는 0건, 승인 후 3건이다. 같은 홈에서 `learn`부터 새 승인으로 반복하면 155일차 조회까지 포함해 2건이 더 나온다. 이 수치는 구성한 예제의 결과다. `adapt withdraw reports`로 중지한다. `--mode source`와 다른 새 디렉터리를 쓰면 합성 코드 리뷰를 연결한다. 두 예제는 모델·외부 채널을 호출하지 않는다.

## 장기 사건과 보완 경보

- 중앙의 `control.history_days`는 기본 14일이다. 30·90·180·365일을 선택할 수 있다. `immunity control timelines`로 확인한다. 5분 넘게 떨어진 신호만 장기 검토에 쓴다. 후보 64건 초과 시 판단을 보류한다. 신호는 설정한 기간, 검토 기록은 90일과 선택 기간 중 긴 쪽을 적용해 처리 주기에 정리한다. 14일보다 긴 신호 쌍에 단기 판정률을 적용하지 않는다.
- [보완 계획](adapt.ko.md)의 `defense_reviews.NAME.history_days`는 별도 설정이다. 생략하면 기존 최대 1시간 규칙이 유지된다. 장기 계획은 새 이름으로 만들고 30·90·180·365일 중 하나를 고른다. `runtime`은 허용한 운영 신호만 사용한다. `source`는 고정한 코드 검토와 지정 파일도 재확인한다. `author`를 `ai`로 설정하면 연구 권한과 예산이 있는 경로에 집계만 보낸다.
- 같은 주체의 세 영역에서 두 선행 신호와 대상 신호가 엄격한 순서로 발생해야 한다. 첫 신호가 대상보다 14일 넘게 앞서야 한다. 단순 접속 상태와 판정 누락은 선행 근거에서 제외한다. 같은 초에는 순서를 추정하지 않는다. 재발한 신호가 과거의 유효한 순서를 가리지 않게 한다.
- 검증 기간은 학습 판정이 끝난 뒤 시작한다. 장기 검증에는 학습에 등장한 주체를 재사용할 수 없다. 미검토 자료를 정상으로 학습하지 않는다. 새 오탐이나 기존 정탐 손실이 있으면 교체할 수 없다.
- 장기 모드의 `incoming`은 시간순 스냅숏으로 나눠도 된다. 승인된 두 선행 신호만 가명으로 로컬 DB에 이어서 보관한다. 대상 신호는 새 입력에 있어야 한다. 합계 5만 건을 넘으면 검토를 중단한다. 다음 정상 처리 때 보존 기간을 적용하고 철회 시 선행 기록을 지운다. `status`의 `timeline`에서 세 신호와 시각을 확인할 수 있다. 입력 파일과 승인 이력의 보존은 운영자가 관리한다.

## 활동이 뜸할 때의 상태 점검

관리하는 디렉터리, 자산 관리 시스템이나 EDR에서 완전한 현재 목록을 주기적으로 내보낸다. 이 기능은 운영자가 제공한 목록을 검증한다. 접근 권한을 새로 만들거나 장비를 직접 탐색하지 않는다. 아래는 기존 `control` 설정 또는 전용 제어 설정 파일에 합칠 예시다. 수집기와 수신자의 조직·신원 키·출처·구역을 일치시키고 수신자별로 각각 서명한다.

```json
{
  "tenant": "example",
  "audience": "central",
  "identity_env": "DI_IDENTITY",
  "history_days": 180,
  "inventory": {
    "source": "inventory-sensor",
    "zone": "identity-audit",
    "key_env": "DI_INVENTORY",
    "baseline": "<absolute-baseline-file>",
    "fingerprint": "<reviewed-fingerprint>",
    "snapshot": "<absolute-current-file>"
  }
}
```

1. 기존 신원 키와 구분되는 전용 서명 키를 보안 저장소에서 공급한다. 다른 수집기의 키·출처·신뢰 구역과 분리한다. 원본 목록은 신뢰된 수집기에서만 처리한다. `actor`에는 해당 계정의 안정적인 식별자, `object`에는 대상의 불변 식별자를 넣는다. 비밀값, 인증 토큰, 파일 본문은 넣지 않는다.
2. 관리자가 정상 상태를 검토한 JSON 배열을 `immunity control --config COLLECTOR baseline-state < approved.json`에 입력한다. 결과를 보호된 기준 파일에 저장하고 `fingerprint`를 별도로 확인해 신뢰 설정에 고정한다. 수집기가 임의로 정상 기준을 갱신할 수 없게 분리한다.
3. 현재 목록은 아래 형식으로 `immunity control --config COLLECTOR attest-state < observed.json`에 입력한다. `observed`는 예시 값을 실제 관찰 시각의 유닉스 초로 교체한다. 완전한 목록을 확보했을 때만 `complete`를 참으로 둔다. 성공한 서명 결과만 수신자의 `snapshot` 파일로 원자적으로 교체한다.
4. 기존 중앙 작업자와 현장 작업자가 주기적으로 읽는다. 수동 실행은 `immunity --home HOME control --config RECEIVER tick`, 조회는 마지막 인자를 `inventory`로 바꾼다. 상태가 `unavailable`이면 수집 누락·서명·시각·설정을 조사한다. 오래된 차이는 마지막 확인 기록일 수 있다.

```json
{
  "observed": 1700000000,
  "complete": true,
  "items": [
    {"actor":"account-a","kind":"agent","object":"endpoint","state":"enabled"},
    {"actor":"account-a","kind":"credential","object":"device-b","state":"present"}
  ]
}
```

`kind`는 `account`, `credential`, `privilege`, `startup`, `agent`, `logging`, `configuration`, `integrity`, `deployment` 중 하나다. `state`는 `present`, `enabled`, `disabled` 또는 사전에 계산한 64자리 소문자 16진수 지문이다. 최대 4,096항목, 파일당 2 MiB다. 관찰 시각이 300초 이상 지났거나 미래이면 새 조치에 쓰지 않는다. 이 한도에 맞춰 최신 목록을 제공해야 한다.

## 어디까지 제한하는가

최초 차이는 중앙에서 검토를 알린다. 기준에 **추가된** 계정·인증 수단·권한·자동 시작 항목이 활성 상태로 하루 이상 간격을 두고 보존 기간 안에서 두 번 확인되면 내부 신호 `service.persistence`를 만든다. 중간에 사라지면 다시 처음부터 확인한다. 두 시점 사이에 계속 존재했다는 보장은 없다. 변경·누락·비활성 항목은 검토만 한다. 일반 수집기는 이 신호를 보낼 수 없다.

현장에서는 같은 계정에 대해 별도 신뢰 구역과 영역의 최신 인증 신호도 필요하다. 예를 들어 `network.unusual`, `service.persistence`, `vdi.risk`를 모두 요구하고 `database.read`만 대상으로 지정할 수 있다. [정책 검증·승인·배포 절차](enterprise.ko.md)를 그대로 적용한다. 검증 서명에는 기준 지문·조직·수집 출처·구역·보존 기간이 연결된다. 기준이 바뀌면 다시 심사한다. 승인된 AI 경보만으로 제한을 만들 수 없다.

현장 제한은 계정 단위다. 단순 세션 존재, 공용 장비, 이전 경보만으로는 발동하지 않는다. 기한은 독립 신호 시각과 서명된 정책 기간으로 정한다. 목록 재조회로 연장하지 않는다. 수집이 끊기면 새 제한을 만들지 않으며 기존 제한은 기한 또는 정책 복구까지 유지된다. 실제 효과는 적용한 제품 게이트에 한정된다. 이 경로가 임의의 장비를 격리하거나 계정을 삭제하지 않는다.

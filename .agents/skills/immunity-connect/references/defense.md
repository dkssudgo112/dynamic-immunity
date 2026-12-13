# 관측에서 방어로

외부 모델 작성이 필요한 경우 설계 홈에서 `immunity --home PRIVATE/design ai status`로 권한을 점검한다. 설치 시 `init --ai`, 기존 홈은 `ai setup`으로 관리 프로필을 준비한다. `--provider defender`는 `adapter` 역할을 사용하고, 독립 작성자는 `adapter_review`를 허용한 뒤 `--reviewer`로 지정한다. 실제 추론 시험에는 비용이 발생할 수 있다.

`projection`은 수집용이다. 방어 후보에는 독립적으로 확인된 정상·제한 업무 사례가 필요하다. 수집한 이벤트의 성공 여부나 모델의 추정을 정답으로 쓰지 않는다. 관측 명부의 필드를 수정해 권한을 높이지 않는다.

## 검토한 업무 사례가 있을 때

훈련 파일은 JSON 배열이다. 예를 들어 한 행은 다음과 같다.

```json
{"id":"c7","actor":"u7","time":1700000000,"target":"service.read","label":"normal","event":{"op":"view","who":"u7","when":1700000000,"scope":"own"}}
```

`id`는 고유해야 한다. `label`은 `normal` 또는 `incident`이고 `target`은 운영자가 검증한 도메인과 작업이다. 새 사용자와 별도 업무 사례를 검증용으로 보류한다.

수집한 형식으로 관측 모드의 정책을 시험하려면 검토자가 준비한 `PRIVATE/reviewed/payroll.json`을 사용한다. 파일명은 시스템 ID에 맞춘다. `immunity --home PRIVATE/observer onboard connect PRIVATE/payroll-v1/inventory.json --reviewed PRIVATE/reviewed`를 실행한다. `design.mode`가 `observe`인지, `shadow.decoded`와 `shadow.would_deny`가 독립된 정답과 일치하는지 확인한다. 학습 사례가 없는 상태나 필드 변경은 별도로 보고한다. 자동 차단은 발생하지 않는다.

## 독립적인 설계와 SDK 생성

명세와 요청 쌍이 있으면 각 행에 `request` 객체를 추가한다. `operation`에는 operationId, `body`에는 해당 요청 객체를 둔다. 아래는 감사 GET이 하나인 경우다. 여러 개면 `--source ID`로 지정한다. 요청 쌍이 없는 이벤트 학습에서는 `--openapi`를 생략한다.

```bash
immunity --home PRIVATE/design onboard wizard PRIVATE/candidate --non-interactive \
  --tenant office --system payroll --training reviewed.json --openapi api.json --provider local
immunity onboard inspect PRIVATE/candidate/spec.json reviewed.json
```

설계를 검토한다. 생성된 경우 `sdk`의 읽기 메서드와 사전 검사 훅의 인자, 작업 범위를 제품과 대조한다. 명시적으로 요청된 학습은 `immunity --home PRIVATE/design onboard register PRIVATE/candidate/designer.json`으로 등록한다. 비용이 드는 새 작성기 호출은 별도 허용 범위에서만 사용한다. 후속 작업은 전용 홈의 `defender run` 또는 독립된 `onboard watch`에서 구동한다.

## 실제 거부를 요청한 경우

제품이 제공하는 실행 전 훅이나 서버 측 호출 지점에서 인증된 사용자, 승인된 작업, 실제 전송할 본문을 고정한다. 기존 권한 검사를 유지한다. 후처리 로그만 있으면 사전 거부를 보장할 수 없다. 실행 모드와 신뢰 설정을 포함한 별도 계약이 필요하다.

조직이 제공한 `spec`, `trust`, `node`가 들어 있는 파일에 `immunity onboard prepare INTENT NEW_DIRECTORY`를 사용한다. 역할별 설정을 분리한다. `onboard review`에서 해시와 보류 표본 결과를 확인한다. 승인과 서명을 대행하지 않는다. 격리 환경에서 정상 허용, 선택 거부, 원래 거부 유지, 무관한 계정, 장애 및 복구를 제품의 실제 결과로 시험한다. `onboard status`로 시범과 일반 적용을 구별한다. 설치된 저장소에 `immunity-onboard`가 있으면 그 배포 절차를 따른다.

---
name: immunity-onboard
description: Register a user-owned product in Dynamic Immunity, discover its log or OpenAPI format, generate or verify an adapter, or review a staged adapter rollout. Use for 신규 시스템 등록, 어댑터 생성, 변경된 이벤트 형식 검증 and pilot recovery. Ordinary HTTP proxy setup and general security advice are separate tasks.
---

# Dynamic Immunity 시스템 등록

저장소의 [연동 안내](../../../docs/onboarding.ko.md)와 현재 설치의 `immunity onboard --help`를 기준으로 작업한다. 실제 제품의 관리 권한과 실험 범위를 먼저 구분한다.

1. 운영자가 제공한 이벤트 배열로 `immunity onboard discover RECORDS`를 실행한다. 제공된 OpenAPI 3 JSON이 있으면 `--openapi FILE`을 더한다. 이 결과는 연동 힌트다. 임의 주소 탐색이나 자격 증명 수집을 시도하지 않는다.
2. 신뢰할 수 있는 업무 결과와 인증 주체가 포함된 표본으로 `immunity onboard inspect SPEC TRAINING`을 실행한다. 기존 어댑터가 맞는지, 분류할 수 없는 작업과 충돌하는 필드가 있는지 확인한다. 예시가 없으면 로컬 `python scripts/onboard_lab.py --schema-change`로 먼저 구조를 검증할 수 있다. 데모 기록을 운영 근거로 쓰지 않는다.
3. 사용자가 지정한 전용 홈과 설정으로 `immunity --home DESIGN_HOME onboard register DESIGNER_CONFIG`를 실행한다. 첫 연동은 관찰 모드를 권장한다. 비용이 드는 모델 호출은 사용자가 허용한 경우에만 해당 설계 역할에 지정한다. 키 값과 원본 이벤트를 채팅, 공개 저장소 또는 외부 모델 프롬프트에 옮기지 않는다.
4. 활성화 요청이면 권한 범위와 연결 지점을 확인한다. 평가용 계정과 사례 ID는 훈련 및 현장 점검에서 분리한다. `onboard review`로 확인한 서명 대상 해시, 어댑터 코드, 작업 범위와 검증 결과를 보고한다. 관리자 결정과 별도 승인 서명이 있어야 배포가 진행된다. 검토자를 대신해 승인하거나 합성 상태를 운영 노드에 입력하지 않는다.
5. `onboard status`에서 시범 노드와 일반 노드의 실제 활성 버전, 정상 여부, 철회 이력과 스키마 변경을 확인한다. 관찰·후보·시범·일반 적용을 구분한다. 서비스 이상, 오탐 또는 서명 불일치가 있으면 새 배포를 중단하고 마지막 정상 버전을 확인한다.

새로 들어온 검토 완료 사례만 설계 작업의 `feedback` 파일에 추가한다. 응답 성공이나 처음 보는 형식만으로 업무 라벨을 정하지 않는다. 업무별 정상 허용, 제한 대상 거부, 무관한 계정의 작업, 장애 복구를 확인하고 실제 연동과 합성 시험의 범위를 분리해서 전달한다.

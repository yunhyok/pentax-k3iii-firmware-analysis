# CPU 벡터와 타이머 표지 감사

PENTAX K-3 Mark III 2.20의 CPU 레코드에서 기존에 후보로 남겨 둔 256개 벡터와
미러·셔터 문자열 참조를 다시 조사한 기록입니다. 공개 저장소에는 원본, 추출물,
명령 바이트 또는 제조사 리소스를 넣지 않습니다.

## 확정

- 지정된 `decoded.bin` SHA-256과 CPU 레코드 SHA-256을 모두 확인한 뒤 다시
  집계했습니다. RX113의 재배치 가능 벡터 표는 256개 4바이트 항목이라는
  [하드웨어 설명서](https://www.renesas.com/en/document/man/rx113-group-user-s-manual-hardware#page=80)와
  후보 표의 크기·배치를 독립 대조했습니다.
- 256개 중 131개는 0, 125개는 서로 다른 레코드 내부 주소입니다. 비어 있지 않은
  125개 중 95개는 [RXv1 명령 설명서](https://www.renesas.com/en/document/mas/rx-family-rxv1-instruction-set-architecture-users-manual-software-rev130#page=184)의
  2바이트 `RTE` 명령으로 즉시 시작합니다. 따라서 이전 기록의 “같은 짧은
  접두사”를 **즉시 예외 복귀 처리기 95개**로 좁혔습니다. 나머지는 30개입니다.
- 30개 중 18개는 `PUSHM` 두 번, 인터럽트 허용, 24비트 PC 상대 서브루틴 호출,
  `POPM` 두 번, `RTE`의 동일한 완결 래퍼입니다. 이 형태는 Renesas의
  [인터럽트 함수 출력 예](https://tool-support.renesas.com/autoupdate/support/onlinehelp/csp/V8.08.00/CS%2B.chm/Compiler-CCRX.chm/Output/ccrx04c0204y.html)와
  대조했고, 각 호출 목적지는 명령 주소와 부호 있는 변위를 독립 계산해 모두 CPU
  코드 범위 안임을 확인했습니다. 벡터 번호와 목적지는
  [공개 증거 JSON](firmware-progress.json)의 `standard_call_wrappers`에 기록했습니다.
- RX113은 IRQ0~IRQ7에 벡터 64~71을 할당한다는
  [공식 IRQ 모듈 문서](https://www.renesas.com/en/document/apn/rx-family-irq-module-using-firmware-integration-technology#page=8)와
  대조했습니다. 이 여덟 항목 중 IRQ4(벡터 68)는 즉시 `RTE` 처리기이고,
  IRQ0~3·IRQ5~7은 각각 별도 비단순 처리기를 가리킵니다.
- 공식 모듈별 벡터 표를 대조해 비단순 처리기 30개의 인터럽트 소스를 모두
  이름 붙였습니다. 18개 표준 래퍼는 CMT0~3, USB0 resume, RTC alarm/periodic,
  SCI2 네 종류, SCI1 네 종류, SCI5 세 종류입니다. 나머지 12개는 BRK, IRQ0~3·5~7,
  RIIC0의 error/receive/transmit/end입니다. 근거는
  [CMT](https://www.renesas.com/en/document/apn/rx-family-cmt-module-using-firmware-integration-technology#page=7),
  [USB](https://www.renesas.com/en/document/apn/rx-family-usb-host-communications-device-class-driver-usb-mini-firmware-using-firmware-integration#page=5),
  [RTC](https://www.renesas.com/en/document/apn/rx-family-rtc-module-using-firmware-integration-technology#page=6),
  [SCI](https://www.renesas.com/en/document/apn/rx-family-sci-module-using-firmware-integration-technology#page=9),
  [RIIC](https://www.renesas.com/en/document/apn/rx-family-i2c-bus-interfaceriic-module-using-firmware-integration-technology#page=24)
  공식 문서입니다.
- CPU 레코드 전체에서 알려진 미러·셔터 타이머 및 초기화 표지의 주소값을 전수
  검색했습니다. 여섯 표지 모두 정확히 한 번 나타나고, 그 한 곳은 즉시 주소를
  적재하는 명령 형태입니다. 우연히 같은 포인터 값이 다른 데이터에 섞인 경우는
  없었습니다.
- 여섯 표지는 모두 같은 `BSR.A` 목적지로 전달됩니다. 이 목적지에 대한
  `BSR.A` 형태 참조는 220개이고, 그중 160개는 앞 16바이트 안에서 출력 가능한
  문자열 주소를 적재하며 서로 다른 문자열은 150개입니다. 세 타이머 표지는 성공
  경로 이름이 아니라 실패 진단문에 포함된 접두사입니다. 따라서 이 공통 목적지는
  **진단 텍스트 처리 후보**이며, 여섯 문자열 자체는 타이머 생성 API나 처리기 이름의
  증거가 아닙니다.

검증기는 [check_peripheral_records.py](../tools/check_peripheral_records.py)가 원본
해시, 벡터 수, 분류 합계, 30개 소스 이름, 18개 호출 목적지, IRQ4 분류, 공통 텍스트
목적지와 표지 포인터 전수 검색을
한 번에 재검사합니다. [공개 기록 시험](../tests/test_firmware_progress.py)은 분류 합계와
목적지 목록을 별도로 고정합니다.

## 추정과 미확인

- 30개 벡터의 인터럽트 소스는 확정했지만 각 처리기 안의 상태 전이, 주변장치
  레지스터 사용과 카메라 기능 연결은 아직 해석하지 않았습니다.
- IRQ4의 즉시 복귀는 이 이미지에서 별도 처리를 하지 않는다는 정적 증거입니다.
  핀 사용 여부, 보드 배선 또는 실행 중 마스크 상태를 뜻하지는 않습니다.
- 공통 목적지를 진단 출력 계층으로 보는 것은 150종 문자열의 정적 연결에 근거한
  분류입니다. 실제 출력 장치와 포맷팅·동기화 방식은 미확인입니다. 별도의 타이머
  생성·시작·만료 처리기, 주기, RTOS 상태 전이와 실제 미러·셔터 움직임도
  확인하지 않았습니다.

## 다음 검증 지점

1. IRQ와 RIIC0 비단순 처리기의 제어 흐름 및 주변장치 레지스터 접근을 공식 RX113
   주소표와 대조합니다.
2. 진단 문자열 경로와 분리해 실제 미러·셔터 타이머 생성·시작·콜백을 찾습니다.
3. CMT·RTC·SCI·USB 호출 목적지의 상태 갱신을 대조하고, 가능하면 주변장치 접근을
   모델링한 순수 제어 흐름을 에뮬레이션합니다.

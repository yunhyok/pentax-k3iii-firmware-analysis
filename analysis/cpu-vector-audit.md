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
- CMT0 초기화는 [RX113 공식 레지스터 표](https://www.renesas.com/en/document/man/rx113-group-user-s-manual-hardware#page=108)의
  `CMSTR0`, `CMCR`, `CMCNT`, `CMCOR` 주소를 직접 사용합니다. 코드가 가진
  32 MHz 상수에서 CKS=0의 `/8`, `/1000`, `-1`을 순서대로 적용해
  `CMCOR=3999`를 만들고 `CMCNT=0`, compare-match interrupt enable, CMT0 시작
  비트를 설정합니다. 따라서 의도된 CMT0 compare-match 주기는 **1 ms**입니다.
  초기화는 `IR028`을 내리고 `IER03`의 4번 비트를 올리며, 앞서 공식 벡터 표로
  확인한 CMT0 CMI0 벡터 28과도 일치합니다.
- CMT0 CMI0 서비스는 RAM의 64비트 카운터를 매번 1씩 올립니다. 별도의 인접
  32비트 누산기 두 개에는 ROM 고정값 `0x00010001`을 각각 더하고 pending 표지를
  `0xffffffff`로 씁니다. 64비트 하위/상위 carry와 두 32비트 wrap을 분리한 합성
  경계 4건을 독립 모델로 대조했습니다. CMT2·CMT3 서비스는 연속 슬롯의 서로 다른
  함수 포인터를 읽어 null이 아닐 때만 간접 호출합니다. 반면 CMT1 목적지는 여러
  상태와 하위 함수를 다루는 별도 서비스입니다. CMT2 설정 진입점의 직접
  호출·꼬리호출 13곳을 역추적했습니다.
  이 진입점이 쓰는 디스크립터는 채널 2와 `CMSTR1/CMCR/CMCNT/CMCOR`의 CMT2
  주소를 고정하고, CKS=1(`/32`), 우선순위 13, 콜백 슬롯 설정과 시작을 수행합니다.
  공통 콜백 설정 함수의 직접 호출은 이 진입점 안의 1곳뿐이며 같은 정적 방식의
  CMT3 **콜백 등록**은 찾지 못했습니다. CMT2의 상태 선택기는 7행
  `(명령 코드, 콜백)` 표를 사용하며 명령 코드는 `3,1,2,1,2,7,8`, 콜백 목적지는
  7개입니다. 표 밖의 고정 재호출 목적지 하나를 더해 확인된 CMT2 콜백 목적지는
  모두 8개입니다. 표 선택 경로는 compare 값 1000, 별도 고정 경로는 100을
  설정합니다. 이 값은 `CMCOR` 입력이며 PCLKB 실측 없이 실제 시간으로 바꾸지
  않았습니다.
- 연속된 48바이트 디스크립터 네 개를 전수 대조해 CMT0~3 각각의
  `CMSTR/CMCR/CMCNT/CMCOR`, `IR`, `IER`·mask, `IPR` 주소를 확인했습니다.
  CMT3 디스크립터를 선택하는 별도 함수는 CKS=2(`/128`),
  `CMCOR=low16(입력×250)`, `CMCNT=0`으로 설정하고 `IER03` bit 7을 내린 채
  카운터를 시작합니다. 이후 `IR031`이 올라올 때까지 두 서비스 함수를 반복 호출한
  뒤 카운터를 멈춥니다. 직접 호출자는 9곳이며 콜백 설정 함수는 호출하지 않습니다.
  따라서 확인한 CMT3 경로는 인터럽트 콜백이 아니라 **동기 폴링 대기**입니다.
  콜백 설정 함수의 간접·계산 호출 가능성까지 배제하지는 않습니다.
- CMT1 설정 함수는 CKS=0(`/8`), `CMCOR=399`, `CMCNT=0`을 고정하고 호출
  인자로 CMIE와 `IER03` bit 5를 함께 제어한 뒤 `CMSTR0` bit 1을 올립니다.
  직접 호출자는 6곳입니다. CMI1 서비스는 상태 바이트의 0~10을 모두 분기하며,
  각 상태가 자체 조건을 통과하면 동일한 정지·인터럽트 비활성 helper를 한 번
  호출합니다. 분기 성공 여부와 무관하게 공통 끝에서 16비트 호출 계수를 1 올리고
  별도 16비트 표지를 `0xffff`로 씁니다. 상위 선택기에서 확인한 두 입력의 조합
  `(1,1)`, `(2,2)`, `(1,2)`, `(2,1)`, `(255,255)`은 각각 상태
  `0,1,9,10,8`을 선택합니다. 같은 분기의 진단문과 초기화 호출을 대조하면 첫째
  바이트는 소프트웨어의 **mirror selector**, 둘째 바이트는 **shutter selector**에
  묶입니다. 이는 명령 역할의 정적 결합이며 실기 동작 관측은 아닙니다.
- 상태 주소를 즉시 적재하는 15곳을 전수 분류했습니다. 10개 생산 문맥의 리터럴
  쓰기 14곳이 상태 0~10을 모두 덮고, 나머지 5곳은 읽기 문맥입니다. 상태 0·1·9·10은
  두 selector의 조합, 2·3은 mirror 단독, 4·5는 shutter 단독 경로에서 생성됩니다.
  진단문과 같은 분기에서 호출되는 초기화 함수 안의 쓰기를 대조해 상태 6은 mirror
  초기화, 상태 7은 shutter 초기화에 연결했습니다. 상태 8은 두 selector의 동시
  초기화와 세 안전 경로에서 쓰입니다. 계산 주소나 간접 쓰기가 없다고 단정하지
  않습니다.
  이 결과는 CMT0가 **시스템 시간 기반**이고 CMT2·3이 범용 콜백
  통로임을 보이지만, 어느 것도 미러·셔터 타이머라고 연결하지 않습니다.
- RX113은 IRQ0~IRQ7에 벡터 64~71을 할당한다는
  [공식 IRQ 모듈 문서](https://www.renesas.com/en/document/apn/rx-family-irq-module-using-firmware-integration-technology#page=8)와
  대조했습니다. 이 여덟 항목 중 IRQ4(벡터 68)는 즉시 `RTE` 처리기이고,
  IRQ0~3·IRQ5~7은 각각 별도 비단순 처리기를 가리킵니다.
- 구현된 IRQ0~3·IRQ5~7의 진입부를 GNU binutils 2.43의 RX 디스어셈블러와
  별도 최소 명령 해석기로 교차 확인했습니다. 일곱 처리기 모두 해당
  `IR064`~`IR071` 요청 비트와 `IER08`의 같은 번호 enable 비트를 내립니다.
  IRQ3·IRQ5에는 뒤에서 enable 비트를 다시 올리는 정적 경로가 있고, 나머지
  다섯 처리기에는 복귀 전 같은 비트를 올리는 명령이 없습니다. IRQ7의 두 clear는
  앞선 내부 상태 검사 결과에 따라 건너뛸 수 있지만 다른 여섯 처리기의 진입 clear는
  무조건 경로입니다. 이는 핀의 물리 기능이 아니라 CPU 이미지 안 ICU gate 흐름의
  분류입니다. `IR064`~`IR071`과 `IER08` 주소는 RX113
  [공식 레지스터 주소표](https://www.renesas.com/en/document/dst/rx113-group-datasheet-rev120#page=38)와
  일치합니다.
- IRQ0·1·2는 각각 0·6·7, IRQ5는 10을 공통 함수에 넘깁니다. IRQ3은 앞선
  조건에 따라 1·3·5·12 중 하나를 넘기고, IRQ6·7 처리기에는 이 공통 함수의
  직접 호출이 없습니다. 공통 함수는 56바이트 RAM 창을 14개 워드로 초기화한 뒤
  **인수를 워드 번호가 아닌 바이트 변위로 사용해 그 위치부터 4바이트를
  `0xff`로 기록**합니다. 인수 8·10·11에서는 전체 창 대신 워드 변위
  32·40·44만 먼저 지우는 예외가 있습니다. 서로 다른 비제로 바이트로 채운 창에
  0~13을 넣은 순수 모델 14건으로 전체 초기화와 선택 초기화 결과를 독립
  대조했습니다. 이 창은 인접 함수들이 검사·소거하는 공용 상태 마스크이지만,
  각 바이트 변위의 카메라 입력 의미는 아직 붙이지 않았습니다.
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
- RIIC0 네 비단순 처리기와 바로 이어지는 로컬 보조 루틴의 경계를 다음 벡터
  진입점까지 제한해 레지스터 참조를 전수 검사했습니다. TXI는 `ICDRT` 쓰기,
  RXI는 `ICDRR` 읽기를 확인했습니다. TEI도 완료 처리 중 `ICDRR`을 한 번 읽으며,
  EEI는 `ICIER`·`ICSR2`를 중심으로 상태/이벤트를 분기합니다. EEI 진입부에서는
  `ALIE/AL`, `TMOIE/TMOF`, `NAKIE/NACKF`의 같은 비트 쌍을 차례로 검사합니다.
  `ICCR1/2`, `ICMR3`, `ICFER`, `ICIER`, `ICSR2`, 16비트 timeout counter,
  `ICDRT/R` 주소는 모두 같은 [공식 주소표](https://www.renesas.com/en/document/dst/rx113-group-datasheet-rev120#page=38)의
  RIIC0 창과 일치합니다. 이 결과로 네 벡터가 이름만 매칭된 후보가 아니라 실제
  RIIC 데이터·상태 경로임을 확인했습니다.
- RIIC0 코드 앞의 7개 짧은 설정 함수가 연속된 RAM 콜백 슬롯에 함수 포인터를
  쓰는 것을 확인했습니다. EEI의 제한된 서비스 구간에서는 arbitration loss,
  timeout, NACK 쌍이 각각 서로 다른 슬롯을 호출하고, NACK 콜백은 상위 동작 코드
  12·13일 때만 도달합니다. 별도의 완료 경로는 동작/상태 22/20, 23/19,
  13/7, 12/11에서 네 번 호출되며 22와 12는 같은 슬롯을 공유합니다. 22는
  상태 16에서 20으로, 23은 18에서 19로 조건부 전이한 뒤에도 같은 완료 경로에
  들어갑니다. 7개 중 한 슬롯은 이 EEI 구간에서 직접 적재되지 않았습니다.
  설정 함수 7개의 절대 주소 리터럴과 `BSR.A`/`BSR.W` 형태 직접 호출도 CPU
  레코드 전체에서 각각 0건이었습니다. 따라서 등록 경로는 간접 표·계산 호출일 수
  있으며, 설정 함수가 실제 운용에서 쓰인다고 아직 단정하지 않습니다.
  이는 **숫자 상태와 콜백 슬롯의 정적 대응**이며, 콜백이 가리키는 실제 상위
  객체나 master/slave 역할의 이름을 확정한 것은 아닙니다.
- CPU 레코드 전체에서 알려진 미러·셔터 타이머 및 초기화 표지의 주소값을 전수
  검색했습니다. 여섯 표지 모두 정확히 한 번 나타나고, 그 한 곳은 즉시 주소를
  적재하는 명령 형태입니다. 우연히 같은 포인터 값이 다른 데이터에 섞인 경우는
  없었습니다.
- 여섯 표지는 모두 같은 `BSR.A` 목적지로 전달됩니다. 이 목적지에 대한
  `BSR.A` 형태 참조는 220개이고, 그중 160개는 앞 16바이트 안에서 출력 가능한
  문자열 주소를 적재하며 서로 다른 문자열은 150개입니다. 세 타이머 표지는 성공
  경로 이름이 아니라 실패 진단문에 포함된 접두사입니다. 따라서 이 공통 목적지는
  **진단 텍스트 입력**이며, 여섯 문자열 자체는 타이머 생성 API나 처리기 이름의
  증거가 아닙니다. 이 공통 목적지는 256바이트 RAM 라인 버퍼에 문자를 모으고
  CR/LF 또는 포화 때 하위 송신 함수를 부릅니다. 하위 함수는 SCI1 TXI1·TEI1
  요청을 정리하고 DTC 전송 설명자를 만든 뒤 SCI1 제어 레지스터를 갱신합니다.
  DTC, ICU, SCI1 주소와 앞서 확인한 SCI1 벡터 목적지가 모두 공식 표와 일치하므로
  후보였던 역할을 **SCI1 진단 라인 staging/송신 경로**로 좁혔습니다.

검증기는 [check_peripheral_records.py](../tools/check_peripheral_records.py)가 원본
해시, 벡터 수, 분류 합계, 30개 소스 이름, 18개 호출 목적지, IRQ4 분류,
일곱 IRQ gate 연산과 공용 상태 창의 14개 합성 모델, RIIC 서비스 구간의
레지스터 참조 수·세 enable/status 쌍·7개 콜백 슬롯과 호출 조건, CMT0 1 ms
초기화·카운터 경계 4건, CMT1의 11상태 분기·설정 호출자·직접 생산자 전수 조사,
CMT2의 7행 콜백 표와 CMT3 폴링 경로,
공통 텍스트 목적지와 표지 포인터 전수 검색을
한 번에 재검사합니다. [공개 기록 시험](../tests/test_firmware_progress.py)은 분류 합계와
목적지 목록을 별도로 고정합니다.

## 추정과 미확인

- IRQ의 ICU gate, 공용 상태 창의 갱신 규칙, RIIC0의 직접 레지스터 사용과
  상태/콜백 슬롯 대응은 확정했습니다. 각 숫자의 물리 의미, 콜백 포인터의 실제
  대상, IRQ0~3·5~7이 연결된 카메라 센서·스위치 기능은 미확인입니다.
- CMT0의 설정·64비트 카운터, CMT2·3 콜백 슬롯, 네 채널 디스크립터, CMT1의
  설정·11상태 분기와 공통 종료 기록, CMT2의 7행 콜백 표·추가 목적지와 CMT3
  동기 폴링 경로는 확정했습니다. CMT1 두 입력의 mirror/shutter 소프트웨어 역할과
  직접 상태 생산자도 확정했습니다. 두 32비트 누산기의 상위 의미, selector 값과
  상태 0~10의 실제 기구 동작, CMT2의 숫자 명령·콜백이 뜻하는 카메라 동작, CMT3 콜백 설정 함수의
  간접 호출 여부와 실제 시간은 미확인입니다.
- IRQ4의 즉시 복귀는 이 이미지에서 별도 처리를 하지 않는다는 정적 증거입니다.
  핀 사용 여부, 보드 배선 또는 실행 중 마스크 상태를 뜻하지는 않습니다.
- 공통 목적지에서 SCI1·DTC까지의 정적 송신 경로는 확인했지만, 실제 보드의 물리
  포트·배선, 수신 장치, baud 설정, 출력 활성 조건과 실기 로그는 확인하지
  않았습니다. 별도의 타이머 생성·시작·만료 처리기, 주기, RTOS 상태 전이와 실제
  미러·셔터 움직임도 확인하지 않았습니다.

## 다음 검증 지점

1. 공용 56바이트 창의 소비자와 IRQ3·5의 선행 조건을 따라 각 바이트 변위의
   카메라 입력 기능 후보를 좁힙니다.
2. RIIC0 콜백 설정 함수의 호출자와 슬롯에 실제로 등록되는 목적지를 찾아
   master/slave 및 송수신 단계 의미를 구분합니다.
3. CMT1 상태 0~10이 갱신하는 필드와 selector 코드 1·2의 세부 동작을 추적하고, CMT2의 7개 표
   콜백과 추가 목적지의 상태 전이를 분류합니다. CMT3 콜백 설정 함수의 간접 호출
   여부와 PCLKB를 확인한 뒤 실제
   미러·셔터 타이머 생성·시작·콜백과 분리합니다.
4. RTC·SCI·USB 호출 목적지의 상태 갱신을 대조하고, 가능하면 주변장치 접근을
   모델링한 순수 제어 흐름을 에뮬레이션합니다.

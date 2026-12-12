# PENTAX K-3 Mark III 2.20 펌웨어 해석 진행표

2026-12-12 기준. 대상은 컬러 모델용 [리코 배포 파일](https://www.ricoh-imaging.co.jp/english/support/digital/k-3-3.html) `fwdc233b.bin`입니다. 압축 해제본은 78,683,892바이트이며 SHA-256은 `7ff301d585ef7adcd620a15575faa39b4227cc5a27eaa8d754efe50f667a30f9`입니다.

[레코드별 주소와 크기](https://yunhyok.github.io/pentax-k3iii-firmware-analysis/analysis/firmware-structure.html#records) · [AF 후보와 자동 색 설정](https://yunhyok.github.io/pentax-k3iii-firmware-analysis/analysis/firmware-structure.html#vision-routes) · [보조 제어와 설정값](https://yunhyok.github.io/pentax-k3iii-firmware-analysis/analysis/firmware-structure.html#aux-records) · [이번 대조 결과](firmware-progress.json)

## 어디까지 확인했나

**15개 레코드의 경계와 뒤따르는 7바이트를 모두 구분했습니다.** 각 구성 요소가 수행하는 연산과 모든 실행 조건을 해석하는 작업은 진행 중입니다. 바이트 수를 기준으로 기능 해석률을 산출하지 않습니다. 정적 근거, 합성 입력을 이용한 원본 코드 실행, 실제 기기에서 확인한 동작을 구분합니다.

| 순번 | 레코드 | 확인한 범위 | 다음에 확인할 항목 |
|---:|---|---|---|
| 1 | BOOTPARA | +4와 +8의 값이 M0 벡터와 일치 | 나머지 필드의 읽기 위치와 단위 |
| 2 | DRAMPARA | RTOS의 부트 헤더 복사, M0의 139워드 읽기, 모의 레지스터 쓰기 213회 | 채널 간 다른 13워드의 비트 의미와 초기화 단계 |
| 3 | PARTPARA | 저장소 항목과 용량 합계, J와 A의 경계 일치 | 사용 중인 항목별 실제 소비 경로와 시작 전 1,536섹터의 용도 |
| 4 | M0 | 초기화, 보드 설정, 메모리 설정과 저장소 읽기 일부 | 하드웨어 응답을 가정한 분기, BOOT 인계 상태 |
| 5 | BOOT | 파티션 표와 RTOS 적재, 리소스 슬롯 | 적재 항목별 호출 순서와 조건 |
| 6 | RTOS | AF 영역 101개와 선택점 41개, 입력 창·보간·온도 보정과 디포커스 저장, 재판정, 이력, 렌즈 정보와 장면 판정, 명령·부팅 일부 | 실측 신호의 출처, 보정 분기와 렌즈 제어 연결, 미분류 함수와 데이터 |
| 7 | DSP | CEVA-CV 등록 160건, 요청과 계수 배열 일부, ARM 측 후처리 | DSP 내부 연산 순서, 계수 선택과 입력부터 출력까지의 수치 재현 |
| 8 | LINUX | Stubby, 커널, 장치 트리, 일부 적재 경로 | 장치 초기화와 RTOS 간 데이터 교환 |
| 9 | INITFS | ROMFS와 CPIO, 일반 파일 396개 | 실행 파일별 시작 순서, 설정 및 서비스 의존 관계 |
| 10 | SRIC | 두 이미지의 전환 조건과 대기 카운터, 자이로 입력 선택·이력과 보류값 적용 | 재시작 시 RAM 유지, 셋째 활성값의 생성, 센서 축·시간·온도 단위와 나머지 제어 루프 |
| 11 | CPU | RX113 프로젝트명, 주소 배치, 미러·셔터 문자열에 대한 참조를 정적으로 확인 | 타이머별 처리기 및 RTOS 상태 보고 |
| 12 | SHELLCMD | 서로 다른 RTOS 주소를 가리키는 명령 957개와 종료 항목 | 미검증 명령별 인자와 내부 처리 범위 |
| 13 | ICONBIN | 아이콘 리소스 구조, 업데이트 저장 인덱스 | 리소스 ID별 실제 화면과 상태 조건 |
| 14 | FDRVPARA | 시작 섹터와 8개 길이, 논리 드라이브 J·A·B·E·F·G·H·R | 실제 파일 사용처와 각 볼륨 경계의 대조 |
| 15 | RES | 경로·길이 36쌍, 파일 36개, ARM 읽기 대조 | 글꼴 내부 필드, 개별 표시·재생 조건 |

배포 파일에서 압축 본문 뒤에 위치한 버전 표 256바이트와 꼬리말 24바이트는 압축 해제본의 RES와 구분합니다. 버전 표의 세부 필드도 일부만 해석했습니다.

## 다음 검증 순서

1. **위상차 AF의 신호 처리**에서 두 벌의 표본을 채우는 곳과 실제 여백을 찾습니다. 활성 이웃 후보가 긴 창의 계산을 바꾸는 조건, 단축 경로 밖의 위치 보정 항, 실행 마스크와 렌즈별 조건, 슬롯 2부터 렌즈 제어 요청까지를 추적합니다.
2. **장면 판정 입력**에서 0x5312c15c가 사용하는 네 정수와 실시간 통신 플래그를 만드는 곳을 찾습니다. 렌즈 통신 데이터와 내부 필드 사이에 같은 값에서 나온 제약을 유지합니다. 0x63 단정밀도 점수로 경계의 원래 판정을 모두 복원할 수 없으며 선택된 색 모드와 학습 분류명은 구분합니다.
3. **DSP 내부 추론**에서 160,320바이트 공통 배열과 값이 다른 677,696바이트 영역을 구분하고 읽기 순서와 중간 결과를 대조합니다. 원본 모델의 실제 실행과 ARM에 합성 출력을 넣은 시험을 구분합니다.
4. **보조 제어와 메모리**는 셋째 활성값의 작성 위치와 측정 축, 재시작 시 RAM 표지 유지 여부, CPU 벡터 후보 256개와 미러·셔터 타이머, DRAMPARA 채널별 차이, 논리 드라이브 사용처 순으로 추적합니다. 자료가 부족하면 독립적으로 재현할 수 있는 항목을 먼저 조사합니다.

## 검증 이력

### 2026-12-12 · AF 역산에서 남은 네 후보의 조합 구분

- [공개 기록으로 시험 조건을 선택](../tools/check_paf_inverse.py)했습니다. 기존 배율 분포와 두 정수 보정 범위 안에서 135·153·185·188번에 남은 조합 수는 2·2·4·2개입니다. 신호 차이 −25~25와 온도 입력 15·25·35를 조합한 153개 조건 중 공통 두 조건으로는 전부 구분할 수 없었고 세 조건을 고르는 방법 12개가 가능했습니다.
- 차이와 온도 입력 (−21, 15), (−14, 35), (+13, 15)를 네 후보에 넣어 [원본 경로에서 슬롯 2를 12회 재조회](firmware-structure.html#af-inverse)했습니다. 9개 후보의 배율과 두 정수 보정량이 각각 한 조합으로 좁혀졌으며 원본 초기화 표를 따로 읽은 결과와 모두 일치했습니다. 유형 3의 단축 경로와 한정된 입력 집합에서 얻은 결론입니다. 원래 계수 전체와 실제 센서 단위는 미확인입니다.

### 2026-12-12 · AF 입력 창부터 보간·보정·디포커스 저장까지

- [입력 주소와 처리 순서](../tools/check_paf_dispatch.py)를 조사했습니다. 207개 후보 중 17개가 16비트 입력 한 벌 2,484개를 나누고 나머지는 각각 긴 창의 일부를 사용합니다. 일곱 길이를 아우르는 대표 후보 8개에 요청 5종을 주어 5,440개 출력을 대조했습니다. 센서의 물리 배치와 DMA 입력은 미확인입니다.
- [보간과 디포커스 변환](../tools/check_paf_conversion.py) 77건 중 75건은 슬롯 재조회, 2건은 변환 중단을 대조했습니다. 신뢰도 재검사에서 SAD 분수부 −76을 얻은 사례의 최종 SSD 위치와 기록값은 −84였습니다. [원본 계수와 제어 조건](../tools/check_paf_temperature.py)은 후보 207개에서 11개 조합을 찾아 11,520건을 독립 계산했습니다. 실제 온도 단위는 미확인입니다.
- [재판정부터 저장까지 한 호출로 실행](../tools/check_paf_service.py)했습니다. 대표 후보 9개의 선형 신호 108건은 유형 3의 결과를 썼습니다. 평탄 신호 108건은 같은 후보에서 같은 반환값을 주면서 이전 기록을 유지했습니다. 짧은 보정 경로와 합성 신호를 사용했고 동기화 호출을 대체했습니다. [조건별 수치와 한계](firmware-structure.html#af-service)
- [공개 결과 역산](../tests/test_firmware_progress.py)에서 기존 배율 분포와 분류별 보정 범위를 사용하면 후보 9개 중 5개는 가능한 조합이 하나였고 나머지 4개는 2~4개가 남았습니다. 출력 반올림과 제한된 입력을 고려해 실제 계수 판정은 원본 초기화 기록과 구분합니다.
- [상위 후보 재시도](../tools/check_paf_retry.py)는 유형 3 결과를 고정해 따로 검증했습니다. 세 후보가 모두 탈락하면 첫 번호가 남아도 상태 워드를 갱신하지 않습니다. 두 예측이 모두 유효하고 계조 비트가 없는 유형 0 시험에서는 차이 19/20에서 재계산 요청이 갈렸습니다. 실제 선택 조건과 렌즈 이동은 검증하지 않았습니다.

### 2026-12-12 · SRIC 실행 이미지 전환과 자이로 측정 순서

- SHA-256이 일치한 원본으로 통합 검증을 다시 실행했습니다. 직전 두 회차에 공개 측정값으로 계산했던 SRIC 메모리 경계와 FDRVPARA 배치도 일치했습니다.
- [초기화와 전환](../tools/check_sric_handoff.py)을 첫 리셋부터 실행했습니다. RAM 첫 워드가 0일 때 입력 하위 바이트 256종 중 128종에서 두 번째 프로그램에 진입했습니다. 0x05820582일 때는 입력을 읽지 않고 모두 첫 프로그램에 남았습니다. 한 비트씩 표지를 바꾼 32건과 준비 신호가 없는 경우도 대조했습니다.
- 두 번째 프로그램은 모의 전송 결과 256종 중 127에서만 같은 표지를 기록했습니다. 대기 카운터를 갱신하는 벡터 128번을 직접 호출해 301/302, 101/102, 300/301의 경계를 구분했습니다. 전송과 주변장치는 모의 처리했으며 실제 재시작과 RAM 보존은 검증하지 않았습니다.
- [벡터 32번과 필터 상태](../tools/check_sric_gyro_path.py)를 조사했습니다. 신호 선택 1,024건과 상승 에지 이후의 4항 평균을 별도 상태 기록 및 응답과 대조했습니다. 2,001회 연속 호출에서 진입 카운터 1,999에 두 보류값이 측정 결과를 덮었습니다. 셋째 보류값만 0이 아닌 경우에도 유효 비트가 켜졌지만 셋째 활성값은 유지됐습니다. [시험 조건과 수치](firmware-structure.html#sric-samples)

### 2026-12-12 · SRIC 두 실행 이미지의 RAM 초기화 경계

- [공개된 SRIC 초기화 재현값을 다시 계산하는 검증기](../tools/check_sric_memory_layout.py)를 추가했습니다. 벡터 0과 0x8000에서 시작하는 두 이미지 모두 전개 구간의 끝이 0 초기화 구간의 시작과 같고, 0 초기화 구간의 끝은 각 이미지의 초기 SP와 정확히 같습니다.
- 첫 이미지의 복사 구간 뒤 간격은 29,136바이트, 전개와 0 초기화가 이어진 꼬리는 13,512바이트입니다. 두 번째 이미지는 각각 28바이트와 13,672바이트입니다. 이번 실행에서는 원본을 재실행하지 않았으므로 기존 원본 실행 결과 사이의 주소 관계만 독립 대조했습니다. 이 결과로 MCU 모델, 실제 RAM 용량이나 두 이미지의 전환 조건을 확정하지 않습니다.

### 2026-12-12 · FDRVPARA 연속 논리 주소와 4 GiB 비교 경계

- [공개 실측값만 읽는 검증기](../tools/check_volume_layout.py)로 J·A·B·E·F·G·H·R의 시작과 끝을 다시 계산했습니다. 8개 범위는 1 MiB 정렬을 유지하며 빈틈이나 겹침 없이 0부터 3,728 MiB까지 이어집니다. 이를 4 GiB와 비교하면 뒤에 368 MiB가 남습니다. 4 GiB는 계산상의 비교 경계이며 실제 저장 장치 용량이나 물리 파티션 표를 측정한 결과가 아닙니다.
- PARTPARA의 앞 1,536섹터와 본문 1,718,784섹터를 더한 1,720,320섹터가 J의 끝이자 A의 시작과 다시 일치했습니다. 이번 실행 환경에는 원본 해제본이 없어 기존 원본 실행 결과를 재실행하지 않았고, 공개된 `FDRVPARA`·`PARTPARA` 측정값 사이의 독립 산술 대조만 추가했습니다.


### 2026-12-12 · 인식 맵부터 대체 후보 전달까지, 두 경로의 디포커스 비교

- [상위 함수 시험 12건](https://yunhyok.github.io/pentax-k3iii-firmware-analysis/analysis/firmware-structure.html#af-fallback)에서 임시 후보가 통과하면 F2.8 우선 옵션과 관계없이 선택이 유지됐습니다. [대체 경로](../tools/check_paf_fallback.py)가 실행되면 같은 인식 맵에서도 첫 후보가 12에서 26으로 바뀌어 합성 입력 70과 30 중 다른 값이 전달됐습니다. 추가 재검사 설정은 0으로 두었습니다.
- [내부 모드 1의 별도 분기](https://yunhyok.github.io/pentax-k3iii-firmware-analysis/analysis/firmware-structure.html#af-combine)에서 [두 경로 및 저장값 비교](../tools/check_paf_combine.py) 2,166건을 검증했습니다. 기준값 0과 7은 시험 입력입니다. 후속 [비교 기준 계산 시험](https://yunhyok.github.io/pentax-k3iii-firmware-analysis/analysis/firmware-structure.html#af-threshold)에서 원본 함수로 입력 96조합과 경계 192건을 확인했습니다. 별도 보정이 있는 설정, 추가 재검사와 렌즈 구동 연결은 미확인입니다.

### 2026-12-12 · 위상차 신호 탐색, 보간과 대체 후보 채점

- [정수 위치 탐색](../tools/check_paf_cost.py)에서 신호 24건과 국소최소 27조건을 재현했습니다. [보간과 경계값](../tools/check_paf_refine.py)에서 정수 위치·비용 150조합과 합성 신호 14건을 대조했습니다. [탐색과 신뢰도 입력 비교](https://yunhyok.github.io/pentax-k3iii-firmware-analysis/analysis/firmware-structure.html#af-correlation)에서 최초 오차 합이 1,088로 같아도 신뢰도 지표가 3과 16으로 갈리는 원인을 확인했습니다. 실기 표본 배치는 미확인입니다.
- [F2.8 우선순위](https://yunhyok.github.io/pentax-k3iii-firmware-analysis/analysis/firmware-structure.html#af-priority)를 [채점값을 직접 부여한 900건](../tools/check_paf_axes.py)과 [원본 채점 함수](../tools/check_paf_rank.py)로 나누어 확인했습니다. 207개 후보의 번호와 인자를 바꾼 828건, 등급 0~9와 255를 포함한 15쌍을 검증했습니다. 255는 채점에서 건너뛰는 값이고 빈 후보 번호는 208입니다. 상위 함수에서 대체 경로가 실제로 호출되는 조건과 작업 목록 중 첫 번호를 복사하는 지점까지 확인했습니다.

### 2026-12-12 · AF 101개 위치와 이력, 렌즈 정보, SRIC 필터

- [AF 위치도](https://yunhyok.github.io/pentax-k3iii-firmware-analysis/analysis/firmware-structure.html#af-points)에서 [OVF 좌표·선택 이벤트](../tools/check_paf_points.py)와 [방향별 분류](../tools/check_paf_axes.py)를 대조했습니다. 후보 207개는 영역 101개, 수평 45곳과 수직 81곳의 교집합은 25곳입니다. 선택 마스크 41곳은 두 내부 설정 모두 중앙에서 도달했습니다. 101개 영역을 검색할 때는 같은 후보가 이웃 영역에서도 조회돼 중복 포함 415회입니다. 이는 개별 장착 렌즈에서 허용되는 점 수나 물리 배선을 측정한 결과가 아닙니다.
- [후보 기록](../tools/check_paf_records.py)에서 신뢰도 조건 42건과 두 값을 합치는 분기를 대조했습니다. [이력과 배율](../tools/check_paf_history.py)에서는 18회 동안 이전 선택 플래그 3,726건과 환산값 4,347건을 검증했습니다. [같은 후보와 후보가 바뀐 경우](https://yunhyok.github.io/pentax-k3iii-firmware-analysis/analysis/firmware-structure.html#af-history)의 이력 처리가 다릅니다.
- [렌즈 입력 생성](../tools/check_scene_context.py)을 284건 검증했습니다. 기존 818건은 내부 인자를 독립적으로 넣은 분기 시험입니다. 이전 예시에서 +0x32만 변경했으나 실제 생성 경로는 +0x1f와 +0x32를 같은 바이트로부터 계산합니다. [정정과 생산 경로 비교 5건](https://yunhyok.github.io/pentax-k3iii-firmware-analysis/analysis/firmware-structure.html#lens-context)에서 같은 합성 점수와 95·98mm 코드로 판정 4·0을 얻었습니다.
- [자이로 필터 교환](../tools/check_sric_link.py)에서 SRIC와 RTOS의 0x42 응답, 저장, 0x1e 전달, 적용과 재조회를 대조했습니다. 저장 길이 16과 M100 온도 입력 정수 차이 ±5 경계에서 재사용 여부가 갈립니다. [시험 조건과 한계](https://yunhyok.github.io/pentax-k3iii-firmware-analysis/analysis/firmware-structure.html#sric-gyro)에 실기에서 미확인인 부분을 구분했습니다.

### 2026-12-12 · 후보별 실행·신뢰도 조건과 디포커스 전달

[호출부 시험 13건](https://yunhyok.github.io/pentax-k3iii-firmware-analysis/analysis/firmware-structure.html#af-handoff)을 추가했습니다. 207개 후보별 합성 기록을 원본 코드가 읽도록 했습니다. 신뢰도와 실행 조건을 따로 바꿔 중앙 후보 12·26·40을 누적 제외했을 때 첫 후보가 각각 208(미선택)과 10(다른 위치)으로 갈렸습니다. 첫 후보 12와 10에 서로 다른 값을 넣으면 다음 계산이 각각 70과 30을 사용했습니다. 이력 없는 조건과 환산 배율 1에서 대조한 값입니다. [검증 코드](../tools/check_dl_af.py) · [기록의 af.handoff 항목](firmware-progress.json)

### 2026-12-12 · AF 후보와 자동 색 설정, 보조 레코드 4개

- [ARM 후처리와 속성 교대](../tools/check_dl_properties.py)에서 8건을 검사했습니다. 첫 합성 입력의 사람·새 맵 해시가 [개발용 화면 기록](dsp.json) 및 [위상차 AF 시험](../tools/check_dl_af.py)의 입력과 일치했습니다. 운영체제의 전달 순서와 서비스 응답은 모델로 대체했습니다.
- 209개 격자 위치 중 101개를 후보 207개가 참조합니다. 세 프레임에서 621건의 상태를 대조했습니다. 내부 모드 0의 상위 함수 실행 6건에서 사람 점수 51→50으로 첫 반환 후보 12→10, 후속 조건 탈락으로 12→208을 각각 관찰했습니다. 이 숫자는 내부 ID입니다.
- [장면 판정](../tools/check_dl_decision.py) 818건은 독립 계산과 일치했습니다. [자동 선택](../tools/check_dl_color.py)에서 설정 40건과 수동 대조군 10건을 검사했습니다. 정지 사진의 색 계수·곡선은 판정 코드 10개 모두 명시 설정과 일치하며 출력 조합은 5종입니다.
- [메모리·볼륨 설정](../tools/check_parameter_records.py)과 [SRIC·CPU](../tools/check_peripheral_records.py)를 추가로 대조했습니다. PARTPARA에서 1,536 + 880,017,408 ÷ 512 = 1,720,320섹터가 되어 A의 시작점과 일치합니다. SRIC는 Thumb 초기화 일부를 실행했고 CPU는 정적으로 분석했습니다.

### 선행 검증 · 그림 맨 오른쪽과 DSP

- [RES 36개 파일](res-files.json)의 본문은 경로와 길이를 포함해 4,841,125바이트입니다. 과거 그림의 점선은 첫 36바이트를 이미 제외했고 정렬과 체크섬 7바이트를 포함하므로 4,841,096바이트입니다. [경계별 설명](https://yunhyok.github.io/pentax-k3iii-firmware-analysis/analysis/firmware-structure.html#res-files)
- [DSP 대조 기록](dsp.json)에서 사람·새를 나타내는 56×56 맵 두 장과 별도 점수 여섯 개를 구분했습니다. 내부 추론은 미재현 상태입니다.

## 재현 방법

Python 3.12와 NumPy, Unicorn 2.1.4를 사용합니다. [원본 해제 절차](https://yunhyok.github.io/pentax-k3iii-firmware-analysis/analysis/firmware-structure.html#reproduce)를 따르고 저장소 최상위에서 실행합니다.

```sh
python tools/check_firmware_progress.py .private/my-decode/decoded.bin --compare analysis/firmware-progress.json
python -m unittest discover -s tests -p "test_firmware_progress.py" -v
python tools/check_site.py
python tools/check_research_program.py
```

첫 명령은 [통합 검증기](../tools/check_firmware_progress.py)가 원본 해시를 확인한 뒤 결과 전체를 비교합니다. 나머지 명령은 원본 없이도 실행할 수 있습니다. [공개 기록 검사](../tests/test_firmware_progress.py)는 기록 사이의 관계와 판정 경계 계산을 확인합니다. 새 분석은 근거, 반례, 미확인 조건, 재현 방법을 함께 기록합니다. 원본과 추출물은 배포하지 않습니다.

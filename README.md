# PENTAX K-3 Mark III 펌웨어 2.20 분석

**[12월 13일 연구 결산과 미해결 과제](docs/review-20261213.md)** · 2026년 12월 14일 00시(KST) 신규 해석 종료

리코가 배포한 K-3 Mark III 펌웨어 `fwdc233b.bin`을 풀어, 카메라가 부팅하고 사진의 색을 만들고 초점을 맞추고 메뉴를 그리는 코드를 추적한 연구 기록입니다. K-3 II·Q7과 함께 진행한 세 기종 연구의 중심 저장소이기도 합니다.

**문서는 여기서 읽습니다 → [https://yunhyok.github.io/pentax-k3iii-firmware-analysis/](https://yunhyok.github.io/pentax-k3iii-firmware-analysis/)**

<img src="assets/photos/pentax-k3iii.jpg" alt="PENTAX K-3 Mark III" width="320">

<sub>사진: © Jörgens.Mi/Wikipedia, [CC BY-SA 3.0](https://creativecommons.org/licenses/by-sa/3.0/), [Wikimedia Commons](https://commons.wikimedia.org/wiki/File:Pentax_K3III_jm136770_ji.jpg) (크기 축소). 자세한 출처는 [assets/photos/CREDITS.md](assets/photos/CREDITS.md).</sub>

> **먼저 알아 둘 점.** 모든 분석은 PC에서 했습니다. 수정한 펌웨어를 카메라에 설치하거나 실행한 적이 없습니다. 이 저장소에는 카메라에 넣을 수 있는 펌웨어가 없고 원본 펌웨어와 제조사 코드도 없습니다.

## 무엇을 알아냈나

세 기종(K-3 Mark III, K-3 II, Q7)을 같은 네 가지 질문으로 조사했습니다. K-3 Mark III에서 온 지점은 다음과 같습니다.

| 질문 | 알아낸 것 | 아직 모르는 것 |
|---|---|---|
| 펌웨어를 고쳐서 다시 만들 수 있는가 | 무변경 재포장이 배포본과 바이트까지 같음. 색 행렬 함수를 C로 다시 짜서 넣은 후보가 원본 코드의 헤더·체크섬 검사를 통과 | 카메라가 수정본을 받아들이는지, 부팅하는지, 부팅 단계의 인증 |
| Lightroom에서 카메라의 색을 낼 수 있는가 | 2.20 색 설정과 16종 프로파일을 정리하고 모델과 에뮬레이터 10,087건을 대조했습니다. [기존 Lightroom 실측](analysis/lightroom-firmware-dcp-validation.json)에서 2.12 촬영본 Landscape의 24패치 평균 ΔE00은 촬영 설정 프로파일 1.74, Adobe Camera Landscape 3.38입니다. | 2.20 실사의 여러 조명·감도에서 재현 여부. PC 기준 계산과 Lightroom 출력은 별도 지표입니다. |
| AF 동작을 바꿀 수 있는가 | AF 계산의 기본 연산, 렌즈 능력에 따른 구동 방식 분기, 요청 큐와 완료 통지 | 실제 렌즈 통신·모터 이동·초점 정확도 |
| 이 카메라의 화면을 다른 기종에 옮길 수 있는가 | 색공간 선택 화면의 선택·확정·취소와 입력 처리, 아이콘 자원 형식 | 실제 버튼 입력에서 LCD까지. 이식은 시작하지 않음 |

세 기종을 나란히 비교한 현황은 [세 기종 연구 본부](https://yunhyok.github.io/pentax-k3iii-firmware-analysis/analysis/research-program.html)에 있습니다.

**[위상차 AF 재계산부터 디포커스 저장까지](https://yunhyok.github.io/pentax-k3iii-firmware-analysis/analysis/firmware-structure.html#af-service)** — 후보 9개에서 선형 입력 108건은 새 값을 저장했고 평탄 입력 108건은 같은 반환값에도 이전 값을 유지했습니다. [207개 입력 창](https://yunhyok.github.io/pentax-k3iii-firmware-analysis/analysis/firmware-structure.html#af-windows)과 [두 보간 방식·온도 보정](https://yunhyok.github.io/pentax-k3iii-firmware-analysis/analysis/firmware-structure.html#af-conversion)을 함께 대조했습니다.

**[위상차 AF 신호 탐색과 보간](https://yunhyok.github.io/pentax-k3iii-firmware-analysis/analysis/firmware-structure.html#af-correlation)** — 두 합성 신호에서 같은 오차 합 1,088이 신뢰도 입력 202와 1,088로 갈리는 원인을 확인했습니다. [F2.8 후보를 우선하는 조건](https://yunhyok.github.io/pentax-k3iii-firmware-analysis/analysis/firmware-structure.html#af-priority)도 원본 채점 함수와 900건의 비교 시험으로 대조했습니다.

**[101개 AF 영역과 41개 선택점](https://yunhyok.github.io/pentax-k3iii-firmware-analysis/analysis/firmware-structure.html#af-points)** — 광학 뷰파인더의 8방향 입력 656건과 수평·수직 양쪽이 겹치는 25곳을 확인했습니다. [디포커스 이력과 배율](https://yunhyok.github.io/pentax-k3iii-firmware-analysis/analysis/firmware-structure.html#af-history), [렌즈 정보와 장면 판정의 관계](https://yunhyok.github.io/pentax-k3iii-firmware-analysis/analysis/firmware-structure.html#lens-context), [SRIC의 자이로 필터값 재사용](https://yunhyok.github.io/pentax-k3iii-firmware-analysis/analysis/firmware-structure.html#sric-gyro)도 원본 코드에 합성 입력을 넣어 대조했습니다.

**[AF 후보와 장면별 색 설정](https://yunhyok.github.io/pentax-k3iii-firmware-analysis/analysis/firmware-structure.html#vision-routes)** — 원본 ARM 함수에서 사람 맵의 한 값을 51에서 50으로 바꾸자 첫 AF 후보가 12에서 10으로 바뀌었습니다. 207개 후보는 101개 위치를 참조합니다. 장면 판정 818건과 자동 선택 색 계수도 대조했습니다. 합성 시험이며 최종 합초와 실기 인식률은 미확인입니다.

**[15개 레코드의 진행표와 후속 과제](analysis/firmware-progress.md)** — [DRAMPARA·FDRVPARA·SRIC·CPU 분석](https://yunhyok.github.io/pentax-k3iii-firmware-analysis/analysis/firmware-structure.html#aux-records)을 추가했습니다. [실측 기록](analysis/firmware-progress.json)과 [재현 도구](tools/check_firmware_progress.py)에서 확인할 수 있습니다.

**[BOOTPARA의 부트 헤더 투영 범위](https://yunhyok.github.io/pentax-k3iii-firmware-analysis/analysis/firmware-structure.html#bootpara-header-map)** — 18워드에 독립 표식을 넣어 앞 5워드만 선택한 632바이트 생성 결과를 바꾸고, 원본의 <code>+0x38 = 2</code>를 포함한 뒤 13워드는 바꾸지 않음을 확인했습니다. 다른 소비자와 Boot ROM 의미는 미확인입니다.

**[BOOTPARA의 M0 저장 배치](https://yunhyok.github.io/pentax-k3iii-firmware-analysis/analysis/firmware-structure.html#bootpara-m0-layout)** — 업데이트 처리기가 M0 길이를 <code>+0xc</code>에 넣고 <code>+0x10</code>을 바이트 단위 시작 위치로 쓰는 경로를 원본 코드로 대조했습니다. 원본은 LBA 4부터 181블록을 기록하고 마지막 508바이트를 <code>0xff</code>로 채웁니다. 실제 매체와 Boot ROM 실행은 미확인입니다.

**[부트 헤더 뒤 104바이트의 전달](https://yunhyok.github.io/pentax-k3iii-firmware-analysis/analysis/firmware-structure.html#boot-header-trailer)** — BOOT는 632바이트 헤더 뒤 <code>+0x278</code>에서 104바이트를 <code>0x50b70020</code>으로 복사합니다. 이 주소를 “부트 헤더”라고 부른 기존 설명을 정정하고, 업데이트 기록에서 유도한 값과 RTOS 장치 정보 구성 결과를 원본 코드로 대조했습니다. 실제 저장·리셋·Boot ROM은 미확인입니다.

**[부트 헤더 앞 64바이트의 소비 경계](https://yunhyok.github.io/pentax-k3iii-firmware-analysis/analysis/firmware-structure.html#boot-header-usage)** — 원본 M0는 생성 헤더 <code>+0x40</code>부터 끝까지, BOOT 제한 구간은 선택 세 워드와 뒤 트레일러만 읽고 둘 다 <code>+0x0</code>~<code>+0x3f</code>를 읽지 않았습니다. 앞 5워드가 Boot ROM을 향한다는 해석은 추정이며 첫 워드의 의미는 미확인입니다.

**[BOOT cold 로더의 리소스 순서](https://yunhyok.github.io/pentax-k3iii-firmware-analysis/analysis/startup-storage.html#boot-resource-sequence)** — 원본 로더 전체에서 index <code>1→3→10→13→5→6</code> 순서를 재현했습니다. 별도 원본 실행으로 10=BootAdjustWork, 13=ModifiableAdjustWork의 생산·적재와 정상 시작의 선택 조건을 연결하고, 조정 객체 203개의 네 영역별 레코드 수·길이·32바이트 경계와 일반 적용 게이트까지 대조했습니다. 실제 매체의 조정값·저장 길이, 객체별 기능 효과와 특수 16개 레코드의 후속 소비자는 미확인입니다.

**[FDRVPARA 논리 주소 연속성](https://yunhyok.github.io/pentax-k3iii-firmware-analysis/analysis/firmware-structure.html#storage-layout)** — 8개 범위는 1 MiB 정렬로 0부터 3,728 MiB까지 이어집니다. 4 GiB와 비교한 나머지는 368 MiB이지만 실제 저장 장치 용량이나 물리 파티션 표를 뜻하지 않습니다. [공개 기록 전용 검증기](tools/check_volume_layout.py)는 펌웨어 원본 없이 재현할 수 있습니다.

**[DRAMPARA 채널별 레지스터 대응](https://yunhyok.github.io/pentax-k3iii-firmware-analysis/analysis/firmware-structure.html#drampara-channels)** — 채널당 68워드 전부를 독립 표식으로 대조했습니다. 0~66번은 각각 한 곳, 67번은 9곳에 기록되며 두 채널은 기저 주소만 다릅니다. 레지스터 비트 의미와 실제 DRAM 타이밍은 미확인입니다.

**[DRAMPARA 실패 재시도 값](https://yunhyok.github.io/pentax-k3iii-firmware-analysis/analysis/firmware-structure.html#drampara-retry)** — 첫 실패와 두 번째 실패 뒤 29~32번 워드의 네 레지스터가 채널·모드별 고정값으로 교체되는 경로를 원본 코드로 대조했습니다. 모드는 MMIO 입력의 bits 31:28이며, 세 번째 호출 결과는 성공이어도 채택되지 않습니다.

**[DRAMPARA 5단계 상태 프로토콜](https://yunhyok.github.io/pentax-k3iii-firmware-analysis/analysis/firmware-structure.html#drampara-phase-protocol)** — bits 6:4가 단계, bit 0이 요청, bit 8이 오류인 소프트웨어 인코딩과 각 단계가 상태를 두 번 읽는 방식을 원본 M0 합성 실행 21건으로 대조했습니다. 물리적 단계 이름과 실기 DDR 훈련은 미확인입니다.

**[SRIC 실행 이미지의 전환 조건](https://yunhyok.github.io/pentax-k3iii-firmware-analysis/analysis/firmware-structure.html#sric-handoff)** — 첫 리셋부터 두 번째 프로그램 진입까지 실행하고 RAM 표지와 입력 비트의 영향을 구분했습니다. [자이로 필터 시험](https://yunhyok.github.io/pentax-k3iii-firmware-analysis/analysis/firmware-structure.html#sric-samples)에서는 2,000번째 호출에 측정값과 보류값 중 무엇이 남는지 확인했습니다.

**[SRIC 응답의 셋째 워드](https://yunhyok.github.io/pentax-k3iii-firmware-analysis/analysis/firmware-structure.html#sric-third)** — 앞 두 워드는 4표본 평균 함수와 보류값 적용 경로가 갱신하지만, 셋째 워드는 초기화 후 조사한 경로에서 보존되고 0x42 응답에서만 읽혔습니다. 직접 주소 참조와 선택 실행 경로의 결론이며 물리적 의미와 간접 작성 가능성은 미확인입니다.

**[SRIC RAM 초기화 경계](https://yunhyok.github.io/pentax-k3iii-firmware-analysis/analysis/firmware-structure.html#sric-memory)** — 두 실행 이미지 모두 전개 구간 바로 뒤를 0으로 채우며, 그 끝이 각 초기 SP와 일치합니다. [공개 기록 전용 검증기](tools/check_sric_memory_layout.py)로 주소 관계를 재현할 수 있습니다.

**DSP 4MiB 분석** — CEVA-CV 등록 항목 160개를 확인했습니다. 측광 센서와 라이브뷰의 딥러닝 요청, 합성 입력의 ARM 후처리, 개발용 화면의 Person·Bird 맵을 대조했습니다. DSP 자체의 추론과 실기 AF 반영 조건은 미확인입니다. [분석 결과와 한계](https://yunhyok.github.io/pentax-k3iii-firmware-analysis/analysis/firmware-structure.html#dsp) · [검증 기록](analysis/dsp.json) · [검증 도구](tools/check_dsp.py)

**펌웨어 구조 정정** — 개요 그림 오른쪽의 미해석 구간 4,841,096바이트를 모두 분류했습니다. RES 헤더의 36은 파일 수입니다. 글꼴 12개, JPEG 15개, WAV 5개, 비프음 3개, 셸 스크립트 1개의 경계와 내용을 원본 ARM 읽기 코드로 대조했습니다. [구조와 검증 방법](https://yunhyok.github.io/pentax-k3iii-firmware-analysis/analysis/firmware-structure.html#res-files) · [파일별 측정 결과](analysis/res-files.json) · [검증 도구](tools/check_res_files.py)

## 문서 안내

[Cross Processing 프리셋 세 기종 비교](https://yunhyok.github.io/pentax-k3iii-firmware-analysis/analysis/firmware-color-pipeline.html#cross-presets)에서 RGB 표 선택 순서와 채널별 감마 계산을 확인할 수 있습니다. K-3 Mark III와 K-3 II는 프리셋 세 개에 대응하는 입력에서 R·G·B·Y 곡선 3,072개 값이 일치했습니다.

[RAW 현상 설정 경로](https://yunhyok.github.io/pentax-k3iii-firmware-analysis/analysis/firmware-color-pipeline.html#cross-raw)에서 프리셋 1~3을 각각 새 객체에 적용하면 내부 코드는 모두 5이고, 설정 레코드에 따라 곡선이 달라집니다. [셔플 비교](https://yunhyok.github.io/pentax-k3iii-firmware-analysis/analysis/firmware-color-pipeline.html#cross-shuffle)에서는 K-3 Mark III와 K-3 II에 같은 하위 바이트 256개를 넣었을 때 9건에서 네 곡선이 모두 일치했습니다. PC 에뮬레이터로 확인한 결과입니다. 실제 촬영 빈도와 JPEG 출력은 확인하지 않았습니다.

[프리셋 레코드의 모든 설정값과 메이커노트 기록](https://yunhyok.github.io/pentax-k3iii-firmware-analysis/analysis/firmware-color-pipeline.html#cross-preset-settings)을 결산 뒤인 12월 25일에 추가했습니다. 세 프리셋은 Muted에 채도 +4, 0, +1을 준 설정이고 조색은 꺼져 있습니다. K-3 II는 같은 숫자의 레코드에서 조색을 넣습니다. 메이커노트 `0x0235`의 19바이트를 설정 레코드로 바꾸는 코드표를 펌웨어에서 읽었고, 카메라가 현상한 JPEG 한 장의 기록은 셔플용 고정 레코드와 같았습니다. [검증 기록](analysis/cross-preset-settings.json) · [검증 도구](tools/check_cross_preset_settings.py)

**새 조사:** [펌웨어로 확정한 색 처리 경로](https://yunhyok.github.io/pentax-k3iii-firmware-analysis/analysis/firmware-color-pipeline.html)와 [펌웨어 값으로 만드는 색 프로파일](https://yunhyok.github.io/pentax-k3iii-firmware-analysis/analysis/firmware-dcp.html)을 정리했습니다. 실제 펌웨어 2.20으로 카메라의 색 설정 코드를 실행해 Lightroom용 프로파일을 만드는 방법과, 카메라 JPEG과 비교한 결과·한계를 담았습니다.

**프로파일:** Custom Image 16종의 프로파일(DCP)을 [프로파일](https://yunhyok.github.io/pentax-k3iii-firmware-analysis/analysis/color-profiles.html) 절에서 받을 수 있습니다. 모드마다 설명 문서가 있습니다. 프로파일은 각 모드의 출고 설정으로 만들었습니다. 펌웨어 없이 프로파일을 만드는 도구의 설계와 검사는 [프로파일 생성 프로그램 타당성 검토](https://yunhyok.github.io/pentax-k3iii-firmware-analysis/analysis/profile-maker-feasibility.html)에 있습니다.

**펌웨어 대조:** 그동안의 검수는 펌웨어 없이 했습니다. 이번에 리코 공식 페이지에서 받은 펌웨어 2.20(해시가 `evidence.json`과 같음)으로 펌웨어를 읽는 검증기와 재현 스크립트 101개를 다시 돌렸고 101개 모두 결과를 재현했습니다. 비공개 입력, Windows 전용 컴파일러, Q7 펌웨어가 필요한 네 개는 돌리지 못했습니다. 기록은 [docs/audit/2026-11-firmware-verification.md](docs/audit/2026-11-firmware-verification.md)에 있습니다.

**이전 조사:** [RAW 노이즈 감소를 끌 수 있는가](https://yunhyok.github.io/pentax-k3iii-firmware-analysis/analysis/raw-nr-feasibility.html)를 정리했습니다. K-3 III ISO 200·K-3 II ISO 1600의 공개 NR 감지 근거와 제어 후보, 아직 넘지 못한 검증 관문을 담았습니다. 설치용 NR 패치가 아니라 연구 결과입니다.

주제마다 안내 문서가 있습니다. 안내 문서에서 전체 그림을 본 뒤 세부 문서로 들어가면 읽기 쉽습니다.

| 주제 | 안내 문서 |
|---|---|
| 시작하기 | [개요](https://yunhyok.github.io/pentax-k3iii-firmware-analysis/) · [펌웨어 구조와 하드웨어](https://yunhyok.github.io/pentax-k3iii-firmware-analysis/analysis/firmware-structure.html) · [세 기종 연구 본부](https://yunhyok.github.io/pentax-k3iii-firmware-analysis/analysis/research-program.html) · [용어집](https://yunhyok.github.io/pentax-k3iii-firmware-analysis/glossary.html) |
| 부팅과 저장소 | [부팅과 저장소 안내](https://yunhyok.github.io/pentax-k3iii-firmware-analysis/analysis/guide-boot.html) |
| 펌웨어 업데이트 과정 | [업데이트 과정 안내](https://yunhyok.github.io/pentax-k3iii-firmware-analysis/analysis/guide-update.html) |
| 펌웨어 재구축 | [재구축 안내](https://yunhyok.github.io/pentax-k3iii-firmware-analysis/analysis/guide-rebuild.html) |
| RTOS 명령과 셸 | [RTOS 명령 안내](https://yunhyok.github.io/pentax-k3iii-firmware-analysis/analysis/guide-rtos.html) |
| 카메라 내부 색 처리 | [색 처리 안내](https://yunhyok.github.io/pentax-k3iii-firmware-analysis/analysis/guide-color.html) |
| Lightroom 색 프로파일 (세 기종) | [Lightroom 색 프로파일 안내](https://yunhyok.github.io/pentax-k3iii-firmware-analysis/analysis/guide-lightroom.html) · [K-3 Mark III 색 프로파일 모음](https://yunhyok.github.io/pentax-k3iii-firmware-analysis/analysis/color-profiles.html) |
| AF와 렌즈 제어 | [AF와 렌즈 제어 안내](https://yunhyok.github.io/pentax-k3iii-firmware-analysis/analysis/guide-af.html) · [세 기종 AF 기초 비교](https://yunhyok.github.io/pentax-k3iii-firmware-analysis/analysis/af-foundations.html) |
| UI와 화면 자원 | [UI와 화면 자원 안내](https://yunhyok.github.io/pentax-k3iii-firmware-analysis/analysis/guide-ui.html) · [UI 이식 설계 (세 기종)](https://yunhyok.github.io/pentax-k3iii-firmware-analysis/analysis/ui-port-contract.html) |

문서는 결과마다 얼마나 확실한지를 네 가지로 표시합니다: **확인**(원본 코드를 PC 에뮬레이터에서 실행해 관측), **정적 분석**(코드를 읽어서 판단), **모델**(실물 대신 넣은 값), **미확인**. 자세한 뜻은 [개요의 “검증 수준 읽는 법”](https://yunhyok.github.io/pentax-k3iii-firmware-analysis/#levels)에 있습니다.

GitHub에서 HTML 파일을 열면 소스가 보입니다. 오프라인으로 읽으려면 저장소를 내려받아 `index.html`을 브라우저로 여세요.

## 직접 확인하기

펌웨어 없이, 공개된 문서·근거 파일·도구가 서로 맞는지 검사합니다. Python 3.12와 아래 패키지가 필요합니다.

`tools/check_site.py`와 `tools/site_chrome.py`를 실행하려면 Git으로 복제한 저장소가 필요합니다. 릴리스 ZIP은 압축을 풀고 `index.html`을 브라우저에서 열어 읽을 수 있습니다.

```bash
python -m pip install unicorn==2.1.4 numpy==1.26.4 Pillow==10.4.0 tifffile==2023.4.12 opencv-python-headless==4.11.0.86 scikit-image==0.24.0
python inspect_firmware.py --self-test
python verify_findings.py --self-test
python inspect_adobe_profiles.py --self-test
python -m unittest discover -s tests -v
python tools/check_research_program.py
python tools/check_site.py
```

리코 공식 사이트에서 받은 `fwdc233b.bin`이 있으면 압축 해제부터 다시 해 볼 수 있습니다.

```bash
python inspect_firmware.py fwdc233b.bin --output-dir .private/my-decode
python verify_findings.py .private/my-decode/decoded.bin
```

주제별 검증기(`verify_*.py`, `tools/*.py`)의 사용법은 각 문서의 “재현 방법” 절에 있습니다.

### 펌웨어 값으로 색 프로파일 만들기 (K-3 Mark III)

펌웨어에서 읽은 색 표는 `analysis/k3iii-color-tables.json`에 있습니다. 행렬 34개, 채도·색상 행렬 묶음, 감마 기준 곡선, 채도 억제 값, 조색 오프셋, DNG 행렬 표, Custom Image별 출고 설정, Auto Select 장면 표가 들어 있습니다. Custom Image 16종의 DCP는 `profiles/k3iii/k3iii-firmware-<mode>.dcp`에 있습니다. 하나가 약 950 KB이고 16개를 합하면 약 15 MB입니다. 펌웨어 파일은 저장소에 없습니다.

펌웨어 없이 프로파일을 만들려면 `tools/make_k3iii_profile.py`를 씁니다. 이 도구는 색 표 JSON만 읽습니다. 펌웨어 사본(`fwdc233b.bin`, 2.20)이 있으면 에뮬레이터 경로로 같은 프로파일을 만들고 결과를 확인할 수 있습니다. 같은 PC에서 두 경로로 만든 16개 파일은 바이트까지 같습니다.

v0.5.0에서 공개한 DCP 16종에 이어 Gold의 기준 상태 감마와 조색을 확장 프로파일로 옮겼습니다. Gold 수치 표와 원본 ARM 튜닝 코드의 306건 대조 기록을 공개합니다. Windows 앱은 DCP와 XMP가 들어 있는 ZIP을 내보냅니다. [Gold와 조색 연구](analysis/gold-enhanced-profile.html) · [Firmware Color Studio](https://github.com/yunhyok/firmware-color-studio)

| 도구 | 하는 일 | 필요한 것 |
|---|---|---|
| `tools/make_k3iii_profile.py` | 색 표 JSON만으로 DCP를 만듦(`--mode`, `--all --output-dir`, `--from-raw RAW`, 설정 6종 `--saturation --hue --key --contrast --highlight --shadow`, `--neutral`, `--color-space`, `--look-matrix` + `--name`, `--color-matrix-from`, `--table`). 주지 않은 설정은 카메라의 출고 값을 씀 | numpy |
| `tools/k3iii_color_engine.py` | 펌웨어와 같은 정수 계산을 하는 색 엔진. 색 표 JSON만 읽음 | numpy |
| `tools/check_color_engine.py` | 엔진을 펌웨어 에뮬레이터와 대조해 `analysis/k3iii-color-engine-checks.json`과 비교. `--decoded`가 없으면 공개 해시만 검사 | numpy (`--decoded`에는 unicorn 2.1.4) |
| `tools/check_profile_accuracy.py` | 공개한 프로파일 각각을 색 모델과 대조해 `analysis/k3iii-profile-accuracy.json`과 비교 | numpy |
| `tools/export_color_tables.py` | 풀어 둔 펌웨어 이미지에서 색 표를 읽어 JSON을 씀 | numpy |
| `tools/build_profile_pages.py` | DCP 16개, `analysis/color-profiles.html`, 모드별 문서 16개, `analysis/k3iii-profile-data.json`을 만듦(`--check`) | numpy |

펌웨어 사본으로 확인하는 도구는 다음과 같습니다.

| 도구 | 하는 일 | 필요한 것 |
|---|---|---|
| `tools/k3iii_tuning_emulator.py` | 카메라의 색 설정 루틴(ImageTuning)을 CPU 에뮬레이터에서 실행해 색 레지스터 값을 읽음 | unicorn 2.1.4, numpy |
| `tools/firmware_color_model.py` | 펌웨어 색 단계(색 행렬 → 감마 → YC 변환 → 채도 억제)를 계산하고 DCP 태그로 옮기는 모델 | numpy |
| `tools/build_firmware_dcp.py` | Custom Image 16종의 DCP를 만듦(`--mode` 또는 `--all`, 슬라이더·색공간 옵션) | unicorn 2.1.4, numpy |
| `tools/check_firmware_color.py` | 모드별 레지스터 해시와 구조, 공개 표준과의 대조를 `analysis/firmware-color-pipeline.json`과 비교 | unicorn 2.1.4, numpy |
| `tools/compare_camera_jpeg.py` | 같은 RAW의 카메라 JPEG과 펌웨어 모델·DCP의 색차(ΔE00)를 계산. RAW의 설정 기록(메이커노트 태그 0x0247)을 읽어 씀(`--contrast` 등으로 바꿀 수 있음) | unicorn 2.1.4, numpy, rawpy, opencv-python-headless |
| `tools/check_dcp_against_sdk.py`, `tools/dng_sdk_harness.cpp` | DCP의 LookTable·톤 곡선 계산을 Adobe DNG SDK의 참조 루틴과 대조. SDK 소스는 따로 받아야 하며 하네스에는 Adobe 코드가 없음 | g++, numpy |
| `tools/profile_bridge.py` | JSON으로 DCP를 만드는 기존 도구. `ProfileEmbedPolicy`, `ProfileCopyright`, `BaselineExposureOffset`, `DefaultBlackRender` 태그를 추가로 받음 | 표준 라이브러리 |

```bash
python tools/make_k3iii_profile.py --all --output-dir my-profiles
python tools/make_k3iii_profile.py --from-raw IMGP0001.PEF --output IMGP0001.dcp
python tools/check_color_engine.py --compare analysis/k3iii-color-engine-checks.json
python tools/check_profile_accuracy.py --compare analysis/k3iii-profile-accuracy.json
```

```bash
python -m pip install unicorn==2.1.4 numpy rawpy opencv-python-headless
python inspect_firmware.py fwdc233b.bin --output-dir .private/my-decode
python tools/build_firmware_dcp.py .private/my-decode/decoded.bin --all --output-dir my-profiles
python tools/check_firmware_color.py .private/my-decode/decoded.bin --compare analysis/firmware-color-pipeline.json
python tools/compare_camera_jpeg.py IMGP0001.PEF --jpeg IMGP0001.JPG --decoded .private/my-decode/decoded.bin
```

근거 파일은 `analysis/firmware-color-pipeline.json`(모드별 해시와 구조), `analysis/firmware-color-validation.json`(비교 결과와 한계), `analysis/k3iii-color-engine-checks.json`(엔진과 에뮬레이터 대조: 10,087개 사례, 불일치 0), `analysis/k3iii-profile-accuracy.json`(프로파일과 색 모델 대조)입니다. 단위 테스트는 펌웨어 없이 도는 `tests/test_color_engine.py`와 `tests/test_firmware_color_model.py`이고, 환경 변수 `PENTAX_K3III_DECODED`에 `decoded.bin` 경로를 주면 펌웨어를 실제로 실행하는 시험도 돕니다. Lightroom에서의 결과는 아직 재지 않았습니다.

## 저장소 구성

| 경로 | 내용 |
|---|---|
| `index.html`, `glossary.html`, `analysis/*.html` | 분석 문서 |
| `analysis/*.json`, `analysis/*.tsv`, `evidence.json` | 측정 결과(근거 파일) |
| `analysis/research-program.json` | 세 기종 현황 데이터. `tools/build_research_program.py`가 HTML로 만듭니다 |
| `inspect_firmware.py`, `verify_*.py`, `tools/` | 분석·검증 도구 |
| `profiles/k3iii/` | Custom Image 16종의 Lightroom 프로파일(DCP) |
| `source/` | 재배포 조건을 확인한 공개 소스 사본과, 직접 작성한 재구성 C 코드(`source/reconstructed/`) |
| `tests/` | 단위 테스트 |
| `assets/`, `site-map.json`, `tools/site_chrome.py`, `tools/check_site.py` | 문서 스타일, 문서 목록, 내비게이션 갱신·검사 도구 |
| `docs/audit/` | 문서 검수 기록 (무엇을 확인했고 무엇을 고쳤는지, 판단이 필요한 항목) |
| `docs/releases/` | 릴리스 노트 |

문서를 추가하거나 순서를 바꿀 때는 `site-map.json`을 고친 뒤 `python tools/site_chrome.py`를 실행하면 모든 문서의 상단 메뉴와 이전·다음 링크가 갱신됩니다.

## 릴리스

[릴리스 목록](https://github.com/yunhyok/pentax-k3iii-firmware-analysis/releases)에서 문서와 도구를 묶은 ZIP과 SHA-256을 받을 수 있습니다. `docs/releases/<태그>.md`를 main에 병합하면 릴리스 워크플로가 검사를 돌린 뒤 릴리스를 만듭니다.

## 공개 범위

공개 자료는 직접 작성한 분석·검증 도구, 측정 결과, 재배포 조건을 확인한 공개 소스 사본입니다. 펌웨어에서 읽은 색 표(`analysis/k3iii-color-tables.json`)와 Custom Image 16종의 프로파일(`profiles/k3iii/`)도 공개합니다. 펌웨어 없이 도는 색 엔진과 프로파일 생성 도구도 저장소에 있습니다. 원본 펌웨어 파일과 제조사 코드의 디컴파일 결과는 공개하지 않습니다. 리코의 펌웨어 이용 조건에는 복제, 역분석, 양도를 제한하는 조항이 있습니다. 색 표를 공개한 것은 저장소 소유자의 결정입니다. 제조사의 비공개 소스나 전체 펌웨어 빌드 환경을 복구한 것이 아닙니다. 사진의 라이선스는 [assets/photos/CREDITS.md](assets/photos/CREDITS.md)에 따로 적었습니다.

## 관련 저장소

- [K-3 II 펌웨어 분석](https://github.com/yunhyok/pentax-k3ii-firmware-analysis)
- [Q7 펌웨어 분석](https://github.com/yunhyok/pentax-q7-firmware-analysis)

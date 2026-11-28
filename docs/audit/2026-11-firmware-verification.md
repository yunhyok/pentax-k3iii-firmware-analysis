# K-3 Mark III 펌웨어 2.20 검수 및 세 기종 연구 본부 동기화 기록 (2026-11-29)

## 1. 점검 범위
- 대상 바이너리: `fwdc233b.bin` → `.private/decoded/decoded.bin` (78,683,892바이트, RTOS SHA-256 `342d2f35405e8daf1797dfe431d2e4aa70f4b52a2c242a29df48206672f1dfb4`).
- 기존 고정 검증 계약(`analysis/allocator-replay/*`, `analysis/registry-replay/*`, `analysis/rmw-proof/*`, `analysis/rmw-scope/*`, `tools/check_ui_render_chain.py`)은 무변경 보존했습니다.

## 2. 로컬 검증 결과
- `inspect_firmware.py --self-test`: 15 checks PASS.
- `verify_findings.py --self-test`: gzip round-trip & malformed inputs PASS.
- `inspect_adobe_profiles.py --self-test`: DCP metadata self-test PASS.
- `tools/export_color_tables.py .private/decoded/decoded.bin --compare analysis/k3iii-color-tables.json`: PASS (`{"modes": 19, "matrices": 34, "matches_published": true}`).
- `analysis/allocator-replay/test_replay.py`, `analysis/registry-replay/test_replay.py`, `analysis/rmw-proof/test_verify.py`, `analysis/rmw-scope/test_verify.py`: 모두 PASS.
- `python tools/check_research_program.py --verify-sources` 및 `python tools/check_site.py`: PASS.
- **환경 참고**: 로컬 Windows `.venv`에는 `Pillow`, `tifffile`, `scikit-image`가 미설치이고 Git `core.autocrlf`로 인한 CRLF 체크아웃 차이 때문에 `test_ui_render_chain.py` 및 `build_profile_pages.stale_files()`가 로컬에서 실패합니다. 해당 전체 검증은 `.github/workflows/verify-research.yml`의 Ubuntu Python 3.12 환경에서 의존 패키지 설치와 LF 체크아웃으로 통과를 확인합니다.

## 3. 세 기종 연구 본부(`analysis/research-program.json`) 동기화
- **Q7**: `v0.5.0` 기준 커밋 `d6bd71ae7fc7bf95b4fcc4851de07217d5a13ea7`과 `reports/color-engine-tables.html`·`analysis/color-engine-tables.json` 반영.
- **K-3 II**: `v0.5.0` 기준 커밋 `c91ec9803f28055ead3ff7b52c879cfff70ecf81`과 `analysis/firmware-color-pipeline.html`·`analysis/k3ii-color-tables.json`·`analysis/k3ii-color-engine-checks.json` 반영.

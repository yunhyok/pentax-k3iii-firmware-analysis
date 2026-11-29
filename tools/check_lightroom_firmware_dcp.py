"""Validate analysis/lightroom-firmware-dcp-validation.json invariants without external photos."""

from __future__ import annotations

import json
import re
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_JSON = ROOT / "analysis" / "lightroom-firmware-dcp-validation.json"
HEX64 = re.compile(r"^[0-9a-f]{64}$")
HEX32 = re.compile(r"^[0-9A-F]{32}$")
FORBIDDEN_PATH_TOKENS = ("C:\\", "/Users/", "\\Users\\", "OneDrive", "yunhy")


def check_validation_file(path: Path = DEFAULT_JSON) -> dict:
    raw_text = path.read_text(encoding="utf-8")
    for token in FORBIDDEN_PATH_TOKENS:
        if token in raw_text:
            raise ValueError(f"forbidden local path token {token!r} found in {path}")
    data = json.loads(raw_text)
    if data.get("schema_version") != 1:
        raise ValueError("expected schema_version == 1")
    if data.get("version") != "16.0.1" or data.get("process_version") != "15.4":
        raise ValueError("unexpected Lightroom version or Process Version")

    cameras = data["cameras"]
    if set(cameras) != {"k3iii", "k3ii", "q7"}:
        raise ValueError(f"unexpected camera keys: {sorted(cameras)}")
    for cam_key, cam in cameras.items():
        if not HEX64.match(cam["sha256"]):
            raise ValueError(f"{cam_key}: invalid camera DNG sha256")
        if len(cam["camera_jpeg_patches_srgb_255"]) != 24:
            raise ValueError(f"{cam_key}: expected 24 reference patches")
        dcp_sha = cam["offline_dcp"]["dcp_sha256"]
        if not HEX64.match(dcp_sha):
            raise ValueError(f"{cam_key}: invalid offline DCP sha256")

    cases = data["cases"]
    if len(cases) != 14:
        raise ValueError(f"expected 14 Lightroom export cases, found {len(cases)}")

    pixel_hashes: dict[str, str] = {}
    for cid, case in cases.items():
        if case["input_key"] not in cameras:
            raise ValueError(f"{cid}: unknown input_key {case['input_key']!r}")
        if case["dcp_sha256"] is not None and not HEX64.match(case["dcp_sha256"]):
            raise ValueError(f"{cid}: invalid dcp_sha256")
        audit = case["tiff_audit"]
        if not (audit.get("software") or "").startswith("Adobe Photoshop Lightroom Classic 16.0.1"):
            raise ValueError(f"{cid}: unexpected TIFF Software {audit.get('software')!r}")
        if audit.get("bits_per_sample") != [16, 16, 16] or audit.get("compression") != 1:
            raise ValueError(f"{cid}: expected 16-bit uncompressed TIFF")
        if not HEX64.match(audit["pixel_data_sha256"]) or not HEX64.match(audit["icc_sha256"]):
            raise ValueError(f"{cid}: invalid TIFF pixel or ICC sha256")
        xmp = audit["xmp_crs"]
        if xmp["CameraProfile"] != case["requested_profile"] or case["sdk_develop"]["CameraProfile"] != case["requested_profile"]:
            raise ValueError(f"{cid}: CameraProfile mismatch")
        if not HEX32.match(xmp["CameraProfileDigest"]):
            raise ValueError(f"{cid}: invalid XMP CameraProfileDigest")
        if xmp["WhiteBalance"] != "As Shot" or xmp["Exposure2012"] != "0.00":
            raise ValueError(f"{cid}: expected As Shot WB and 0.00 Exposure2012")
        px_sha = audit["pixel_data_sha256"]
        if px_sha in pixel_hashes:
            pair = {pixel_hashes[px_sha], cid}
            if pair != {"q7-fw-landscape", "q7-fw-landscape-own-cm"}:
                raise ValueError(f"unexpected duplicate TIFF pixel hash between {pair}")
        pixel_hashes[px_sha] = cid

        if len(case["patches_vs_camera_jpeg"]["per_patch_srgb_255"]) != 24:
            raise ValueError(f"{cid}: expected 24 rendered patches")

    # Verify summary table numbers match the underlying detailed case records.
    s = data["summary"]
    assert np.isclose(s["k3iii"]["lr_firmware_shot_dcp"]["24p_de00_d65"], cases["k3iii-fw-shot"]["patches_vs_camera_jpeg"]["d65"]["de00_mean"])
    assert np.isclose(s["k3iii"]["lr_adobe_camera_landscape"]["24p_de00_d65"], cases["k3iii-camera-landscape"]["patches_vs_camera_jpeg"]["d65"]["de00_mean"])
    assert np.isclose(s["k3ii"]["lr_firmware_natural_dcp"]["24p_de00_d65"], cases["k3ii-fw-natural"]["patches_vs_camera_jpeg"]["d65"]["de00_mean"])
    assert np.isclose(s["k3ii"]["lr_adobe_camera_natural"]["24p_de00_d65"], cases["k3ii-camera-natural"]["patches_vs_camera_jpeg"]["d65"]["de00_mean"])
    assert np.isclose(s["q7"]["lr_firmware_landscape_dcp"]["24p_de00_d65"], cases["q7-fw-landscape"]["patches_vs_camera_jpeg"]["d65"]["de00_mean"])
    assert np.isclose(s["q7"]["lr_adobe_standard"]["24p_de00_d65"], cases["q7-adobe-standard"]["patches_vs_camera_jpeg"]["d65"]["de00_mean"])

    incam = data.get("in_camera_developments") or {}
    devs = incam.get("developments", {})
    mm_cases = incam.get("lightroom_cases", {})
    if len(devs) != 25 or len(mm_cases) != 31:
        raise ValueError(f"expected 25 developments and 31 multimode LR cases, got {len(devs)} and {len(mm_cases)}")
    for cid, case in mm_cases.items():
        if cid.startswith(("k3iii-dev-", "q7-dev-")):
            lr_de = case["patches_vs_camera_jpeg"]["d65"]["de00_mean"]
            astd_de = case["adobe_standard_vs_camera_jpeg_d65_de00"]
            if lr_de >= astd_de:
                raise ValueError(f"{cid}: expected Lightroom firmware profile ({lr_de}) closer than Adobe Standard ({astd_de})")
    return {
        "cameras": len(cameras),
        "cases": len(cases),
        "unique_pixel_renders": len(pixel_hashes),
        "in_camera_developments_jpegs": len(devs),
        "in_camera_developments_cases": len(mm_cases),
    }


def main() -> int:
    report = check_validation_file()
    print(f"OK: {report['cameras']} cameras, {report['cases']} Lightroom 16.0.1 cases ({report['unique_pixel_renders']} unique renders)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

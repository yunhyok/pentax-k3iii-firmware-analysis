"""Offline K-3 III 2.20 verification. Output is aggregate evidence, no firmware."""
import argparse
import gc
import hashlib
import json
from pathlib import Path

SHA = "7ff301d585ef7adcd620a15575faa39b4227cc5a27eaa8d754efe50f667a30f9"
ROOT = Path(__file__).resolve().parents[1]
EVIDENCE_ORDER = (
    "camera", "version", "decoded_bytes", "decoded_sha256", "properties", "af",
    "decision", "color", "parameters", "peripherals", "paf_records", "scene_context",
    "sric_link", "paf_points", "paf_axes", "paf_cost", "paf_refine", "paf_rank",
    "paf_fallback", "paf_combine", "storage_layout", "sric_memory_layout",
    "sric_handoff", "sric_gyro_path", "paf_conversion", "paf_dispatch", "paf_retry",
    "paf_temperature", "paf_service", "paf_inverse", "sric_third_field",
    "drampara_channel_map", "drampara_retry", "bootpara_header_map",
    "bootpara_m0_layout", "boot_header_trailer", "boot_header_usage",
    "boot_resource_sequence", "drampara_phase_protocol", "boot_adjust_identity",
    "adjust_startup_policy", "adjust_registry", "drive_path_namespace",
)


def analyze(decoded: bytes) -> dict:
    if hashlib.sha256(decoded).hexdigest() != SHA:
        raise ValueError("Expected uncompressed PENTAX K-3 III 2.20 payload")
    import check_bootpara_header_map
    import check_bootpara_m0_layout
    import check_boot_header_trailer
    import check_boot_header_usage
    import check_boot_adjust_identity
    import check_boot_resource_sequence
    import check_adjust_startup_policy
    import check_adjust_registry
    import check_drive_path_namespace
    import check_dl_af
    import check_dl_color
    import check_dl_decision
    import check_dl_properties
    import check_drampara_channel_map
    import check_drampara_phase_protocol
    import check_drampara_retry
    import check_paf_axes
    import check_paf_combine
    import check_paf_conversion
    import check_paf_cost
    import check_paf_dispatch
    import check_paf_fallback
    import check_paf_history
    import check_paf_inverse
    import check_paf_points
    import check_paf_rank
    import check_paf_records
    import check_paf_refine
    import check_paf_retry
    import check_paf_service
    import check_paf_temperature
    import check_parameter_records
    import check_peripheral_records
    import check_scene_context
    import check_sric_gyro_path
    import check_sric_handoff
    import check_sric_link
    import check_sric_memory_layout
    import check_sric_third_field
    import check_volume_layout

    maps = []
    props = check_dl_properties.verify(decoded, capture=maps)
    gc.collect()
    af = check_dl_af.verify(decoded, maps=tuple(maps), after_selection=check_paf_history.verify)
    diagnostic = json.loads((ROOT / "analysis/dsp.json").read_text(encoding="utf-8"))
    references = diagnostic["diagnostic_views"]["maps"]
    if ([m["label"] for m in references] != ["Person", "Bird"]
            or [m["packed_sha256"] for m in references] != af["external_maps"]["sha256"]
            or [props["cases"][0]["active_sha256"][m["matching_message"]] for m in references]
            != af["external_maps"]["sha256"]):
        raise ValueError("Map identity across diagnostic view, property and PAF")
    gc.collect()
    decision = check_dl_decision.verify(decoded)
    gc.collect()
    color = check_dl_color.verify(decoded)
    modes = [c["mode"] for c in color["colour"]["cases"]]
    if decision["independent_lookup"]["custom_image_ids_two_variants"] != [modes, modes]:
        raise ValueError("Lookup differs from automatic colour selection")
    gc.collect()
    parameters = check_parameter_records.verify(decoded)
    gc.collect()
    peripherals = check_peripheral_records.verify(decoded)
    result = {"camera": "PENTAX K-3 Mark III", "version": "2.20", "decoded_bytes": len(decoded),
              "decoded_sha256": SHA, "properties": props, "af": af, "decision": decision,
              "color": color, "parameters": parameters, "peripherals": peripherals,
              "bootpara_header_map": check_bootpara_header_map.verify(decoded),
              "bootpara_m0_layout": check_bootpara_m0_layout.verify(decoded),
              "boot_header_trailer": check_boot_header_trailer.verify(decoded),
              "boot_header_usage": check_boot_header_usage.verify(decoded),
              "boot_adjust_identity": check_boot_adjust_identity.verify(decoded),
              "adjust_startup_policy": check_adjust_startup_policy.verify(decoded),
              "adjust_registry": check_adjust_registry.verify(decoded),
              "drive_path_namespace": check_drive_path_namespace.verify(decoded),
              "boot_resource_sequence": check_boot_resource_sequence.verify(decoded),
              "drampara_channel_map": check_drampara_channel_map.verify(decoded),
              "drampara_phase_protocol": check_drampara_phase_protocol.verify(decoded),
              "drampara_retry": check_drampara_retry.verify(decoded),
              "storage_layout": check_volume_layout.verify(parameters),
              "sric_memory_layout": check_sric_memory_layout.verify(peripherals)}
    gc.collect()
    result["paf_records"] = check_paf_records.verify(decoded)
    gc.collect()
    result["scene_context"] = check_scene_context.verify(decoded)
    gc.collect()
    result["sric_link"] = check_sric_link.verify(decoded)
    gc.collect()
    result["paf_points"] = check_paf_points.verify(decoded)
    gc.collect()
    result["paf_axes"] = check_paf_axes.verify(decoded)
    gc.collect()
    result["paf_cost"] = check_paf_cost.verify(decoded)
    gc.collect()
    result["paf_refine"] = check_paf_refine.verify(decoded)
    gc.collect()
    result["paf_rank"] = check_paf_rank.verify(decoded)
    gc.collect()
    result["paf_fallback"] = check_dl_af.verify(decoded, fallback=check_paf_fallback.verify)["fallback"]
    gc.collect()
    result["paf_combine"] = check_paf_combine.verify(decoded)
    gc.collect()
    result["sric_handoff"] = check_sric_handoff.verify(decoded)
    gc.collect()
    result["sric_gyro_path"] = check_sric_gyro_path.verify(decoded)
    gc.collect()
    result["sric_third_field"] = check_sric_third_field.verify(decoded)
    gc.collect()
    result["paf_conversion"] = check_paf_conversion.verify(decoded)
    gc.collect()
    result["paf_dispatch"] = check_paf_dispatch.verify(decoded)
    gc.collect()
    result["paf_retry"] = check_paf_retry.verify(decoded)
    gc.collect()
    result["paf_service"] = check_paf_service.verify(decoded)
    gc.collect()
    result["paf_temperature"] = check_paf_temperature.verify(decoded)
    gc.collect()
    result["paf_inverse"] = check_paf_inverse.verify(decoded, result)
    if set(result) != set(EVIDENCE_ORDER):
        raise ValueError("Aggregate evidence order does not cover every route")
    result = {key: result[key] for key in EVIDENCE_ORDER}
    return json.loads(json.dumps(result, allow_nan=False))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("decoded", type=Path, help="local decoded.bin (not distributed)")
    parser.add_argument("--compare", type=Path, help="compare all fields against published evidence")
    args = parser.parse_args()
    result = analyze(args.decoded.read_bytes())
    if args.compare:
        if result != json.loads(args.compare.read_text(encoding="utf-8")):
            raise SystemExit("Aggregate evidence differs")
        print("K-3 III 2.20 evidence matched for all verified routes")
    else:
        print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()

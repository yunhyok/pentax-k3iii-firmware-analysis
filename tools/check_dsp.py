"""K-3 Mark III 2.20 DSP registry, loader and vision cross-checks.

Input is the user's decoded.bin. Offsets in the registry are DSP-relative.
No camera I/O, CEVA instruction execution or payload extraction.
"""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import re
from struct import Struct

IMAGE = "7ff301d585ef7adcd620a15575faa39b4227cc5a27eaa8d754efe50f667a30f9"
DSP_HASH = "961913b5f80bce8f825b9745228a24dec72709ad4514d55b3708629427790298"
RECORD = Struct("<8sHHI")
ENTRY = Struct("<I40sI")
WORD = Struct("<I")
MARKER = ENTRY.pack(0xDEADBEEF, b"", 0)


def require(condition, label):
    if not condition:
        raise ValueError(label)


def registry(data, base, target_end):
    """Require both sentinels, the backlink, bounded labels and distinct fields."""
    marks = [m.start() for m in re.finditer(re.escape(MARKER), data)]
    require(marks and not len(marks) % 2, "unpaired registry markers")
    ids, names, targets = set(), set(), set()
    groups, rows = [], []
    for left, right in zip(marks[::2], marks[1::2]):
        start = left + ENTRY.size
        require(left % 4 == 0 and right > start and (right-start) % ENTRY.size == 0,
                "bad table alignment")
        link = right + ENTRY.size
        require(link + 4 <= len(data) and WORD.unpack_from(data, link)[0] == base + left,
                "trailing word does not point to start marker")
        groups.append({"start": hex(left), "end_exclusive": hex(link + 4),
                       "first_index": len(rows), "entries": (right-start) // ENTRY.size})
        for pos in range(start, right, ENTRY.size):
            code, field, target = ENTRY.unpack_from(data, pos)
            label, sep, pad = field.partition(b"\0")
            require(sep and not any(pad) and re.fullmatch(rb"[A-Za-z0-9_]+", label),
                    "invalid name or padding")
            require(code not in ids and label not in names and target not in targets,
                    "duplicate ID, name or target")
            rel = target - base
            require(rel % 2 == 0 and 0 <= rel <= target_end - 32 and any(data[rel:rel+32]),
                    "unaligned or empty target window")
            rows.append({"offset": hex(pos), "id": hex(code), "name": label.decode("ascii"),
                         "target": hex(target)})
            names.add(label)
            ids.add(code)
            targets.add(target)
    return groups, rows


def analyze(decoded):
    require(sha256(decoded).hexdigest() == IMAGE, "expected K-3 III 2.20 decoded.bin")
    import check_dsp_ai
    import check_dsp_load
    import check_dsp_labels
    import check_dsp_requests
    import check_dsp_scores
    import check_dsp_tensors

    pos = 0
    for _ in range(6):
        pos += RECORD.size + RECORD.unpack_from(decoded, pos)[3]
    header = RECORD.unpack_from(decoded, pos)
    require(header == (b"DSP".ljust(8, b"\0"), 4, 2, 0x400000), "record 7")
    begin = pos + RECORD.size
    dsp = decoded[begin:begin+header[-1]]
    require(sha256(dsp).hexdigest() == DSP_HASH, "DSP hash")

    load = check_dsp_load.verify(decoded)
    base = int(load["cases"][0]["destination"], 16)
    for case in load["cases"]:
        require(case["ram_sha256"] == DSP_HASH and int(case["destination"], 16) == base,
                "loader mismatch")
    gaps = [{"start": hex(m.start()), "end_exclusive": hex(m.end()), "bytes": len(m[0])}
            for m in re.finditer(rb"\x00{8192,}", dsp)]
    require(len(gaps) == 5, "large zero runs")
    groups, rows = registry(dsp, base, int(gaps[0]["start"], 16))
    require(len(groups) == 21 and len(rows) == 161, "table count")
    cv = [row for row in rows if row["name"].startswith("CEVA_CV_")]
    require(len(cv) == 160 and dsp.count(b"CEVA_CV_", 0x200000, 0x220000) == len(cv),
            "vision table coverage")
    extra = [row for row in rows if row not in cv]
    require(len(extra) == 1 and extra[0]["name"] == "user_sample_bin", "additional sample")
    counts = Counter(int(row["id"], 16) >> 16 for row in cv)
    requests = check_dsp_requests.verify(decoded)
    catalog = {row["id"]: row for row in rows}
    for item in requests["samples"]:
        row = catalog[item["request_id"]]
        require((row["offset"], row["name"], row["target"]) ==
                (item["descriptor_offset"], item["descriptor_name"], item["target_word"]),
                "independent request-to-table cross-check")
    tensors = check_dsp_tensors.verify(decoded)
    ai = check_dsp_ai.verify(decoded)
    require(ai["rtos_tables"] == [tensors[k]["rtos_va"] for k in ("short", "long")] and
            ai["table_a_shared_bytes"] == tensors["short"]["identical_bytes"],
            "request table mismatch")
    # Bridge two independent ARM replays with the actual synthetic-case
    # bytes. No map, tensor or original firmware bytes go into the report.
    frames = []
    post = check_dsp_scores.verify(decoded, capture=frames)
    views = check_dsp_labels.verify(decoded, patterns=frames)
    require(views["pipe_callback"] == ai["pipe"]["pipe_callback"], "pipe callback")
    require(len(views["maps"]) == 2, "diagnostic map count")
    first_case = post["synthetic_cases"][0]
    for i, view in enumerate(views["maps"]):
        key = post["map_output"]["messages"][i]
        require(view["output_offset"] == post["map_output"]["config_pointers"][i] and
                view["packed_sha256"] == first_case["message_sha256"][key],
                "diagnostic and packed-map paths disagree")
        view["matching_message"] = key
    views["reused_orientation"] = first_case["orientation"]
    require(ai["bitmap"][0]["checked_planar_bytes"] == int(post["score_input"]["offset"], 16),
            "work area layout")
    return {
        "model": "PENTAX K-3 Mark III 2.20", "decoded_sha256": IMAGE,
        "dsp": {"header_in_decoded": hex(pos), "payload_in_decoded": hex(begin),
                "bytes": len(dsp), "sha256": DSP_HASH, "destination": hex(base),
                "zero_runs_at_least_8192_bytes": gaps,
                "zero_run_total": sum(row["bytes"] for row in gaps)},
        "loader": load,
        "registry": {"offsets": "Relative to DSP payload. Targets are absolute words.",
                     "entry_bytes": ENTRY.size, "total": len(rows), "ceva_cv": len(cv),
                     "id_high16_counts_cv": {hex(k): counts[k] for k in sorted(counts)},
                     "verified_backlinks": len(groups),
                     "table_bytes_including_markers_and_links":
                         sum(int(g["end_exclusive"], 16) - int(g["start"], 16) for g in groups),
                     "target_min": hex(min(int(row["target"], 16) for row in rows)),
                     "target_max": hex(max(int(row["target"], 16) for row in rows)),
                     "scope": "Pointers to nonempty 32-byte windows before the first large gap. "
                              "Neither function boundaries nor proof of use in shooting.",
                     "groups": groups},
        "sample_requests": requests, "deep_learning_requests": ai,
        "data_tables": tensors, "output_replay": post,
        "diagnostic_views": views, "descriptors": rows,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("decoded", type=Path)
    parser.add_argument("--compare", type=Path, help="compare with analysis/dsp.json")
    args = parser.parse_args()
    try:
        report = analyze(args.decoded.read_bytes())
        if args.compare:
            require(report == json.loads(args.compare.read_text(encoding="utf-8")), "report mismatch")
            print("DSP matches: 21 tables, 160 CEVA-CV entries + 1 sample, ARM checks passed")
        else:
            print(json.dumps(report, indent=2))
    except (OSError, ValueError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()

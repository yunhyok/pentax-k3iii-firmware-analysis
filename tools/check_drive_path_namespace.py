"""Audit RTOS drive-qualified path literals without publishing their names.

The input is the verified K-3 III 2.20 decoded image.  Output is deliberately
limited to aggregate counts, extensions and static reference forms.  No path,
file content, firmware instruction or extracted resource is emitted.
"""
import argparse
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import re
from struct import pack, unpack_from
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from inspect_firmware import named_records


DECODED_SHA = "7ff301d585ef7adcd620a15575faa39b4227cc5a27eaa8d754efe50f667a30f9"
RTOS_SHA = "342d2f35405e8daf1797dfe431d2e4aa70f4b52a2c242a29df48206672f1dfb4"
RTOS_BASE = 0x52500000
FDRV_DRIVES = "JABEFGHR"
PATH_RE = re.compile(rb"([A-Z]:\\[ -~]{1,255})\x00")


def require(ok, label):
    if not ok:
        raise ValueError("drive path namespace: " + label)


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _rtos(decoded):
    require(_sha(decoded) == DECODED_SHA, "decoded image SHA-256")
    records, _ = named_records(decoded)
    row = next(item for item in records if item["name"] == "RTOS")
    rtos = decoded[row["payload_offset"]:row["payload_offset"] + row["size"]]
    require(_sha(rtos) == RTOS_SHA, "RTOS SHA-256")
    return rtos


def _extension(path):
    leaf = path.rsplit(b"\\", 1)[-1]
    if b"." not in leaf:
        return "(none)"
    return leaf.rsplit(b".", 1)[1].lower().decode("ascii")


def _path_rows(rtos):
    return [(RTOS_BASE + match.start(1), match.group(1))
            for match in PATH_RE.finditer(rtos)]


def _aligned_pointer_references(rtos, paths):
    locations = defaultdict(list)
    for offset in range(0, len(rtos) - 3, 4):
        value = unpack_from("<I", rtos, offset)[0]
        if value in paths:
            locations[value].append(RTOS_BASE + offset)
    return locations


def _mov_pairs(rtos, paths):
    """Find bounded A32 MOVW/MOVT constructions of path addresses.

    The condition field is intentionally ignored, so conditional instructions
    are included.  A pair must use the same destination register within twelve
    aligned instructions.  The result is a reference census, not proof that a
    run-time branch executes.
    """
    last_low = {}
    pairs = []
    for offset in range(0, len(rtos) - 3, 4):
        word = unpack_from("<I", rtos, offset)[0]
        opcode = word & 0x0FF00000
        if opcode not in (0x03000000, 0x03400000):
            continue
        address = RTOS_BASE + offset
        register = (word >> 12) & 0xF
        immediate = ((word >> 4) & 0xF000) | (word & 0xFFF)
        if opcode == 0x03000000:  # MOVW, including conditional forms
            last_low[register] = (address, immediate)
        elif register in last_low and address - last_low[register][0] <= 48:
            low_address, low = last_low[register]
            value = (immediate << 16) | low
            if value in paths:
                pairs.append((low_address, address, value))
    return pairs


def _drive_counts(addresses, paths, drives):
    counts = Counter(chr(paths[address][0]) for address in addresses)
    return {drive: counts[drive] for drive in drives}


def _paired_paths(rows, left, right):
    left_rows = {path[2:].lower(): address for address, path in rows
                 if path[0] == ord(left)}
    right_rows = {path[2:].lower(): address for address, path in rows
                  if path[0] == ord(right)}
    return [(left_rows[key], right_rows[key])
            for key in sorted(left_rows.keys() & right_rows.keys())]


def _probe_file_reader(rtos, pairs):
    """Execute one original reader with modeled open/read/close services."""
    from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_ARM, Uc
    from unicorn.arm_const import (UC_ARM_REG_CPSR, UC_ARM_REG_LR, UC_ARM_REG_PC,
                                   UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2,
                                   UC_ARM_REG_R3, UC_ARM_REG_SP,
                                   UC_CPU_ARM_CORTEX_A15)

    holder, file_object, vtable = 0x10010000, 0x10010100, 0x10010200
    buffer, stack, stop = 0x10011000, 0x1004E000, 0x1004F000
    open_service, close_service, read_service = 0x10012000, 0x10012004, 0x10012008
    reader = 0x53012048
    results = []

    def return_from_service(uc, value=0):
        uc.reg_write(UC_ARM_REG_R0, value)
        uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))

    for first_path, second_path in pairs:
        uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        uc.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_A15)
        uc.mem_map(RTOS_BASE, (len(rtos) + 0xFFF) & ~0xFFF)
        uc.mem_map(0x54500000, 0x400000)
        uc.mem_map(0x10000000, 0x60000)
        uc.mem_write(RTOS_BASE, rtos)
        uc.mem_write(holder + 0x14, pack("<I", file_object))
        uc.mem_write(file_object, pack("<I", vtable))
        uc.mem_write(vtable + 0x20, pack("<I", open_service))
        uc.mem_write(vtable + 0x24, pack("<I", close_service))
        uc.mem_write(vtable + 0x28, pack("<I", read_service))
        uc.reg_write(UC_ARM_REG_CPSR, 0x10)
        events = []

        def hook(machine, address, size, data):
            if address == stop:
                machine.emu_stop()
            elif address == 0x52F50F6C:  # return the modeled file-service holder
                return_from_service(machine, holder)
            elif address == 0x530FDFC4:  # diagnostic assertion
                return_from_service(machine)
            elif address == 0x526AB2A8:  # memset
                destination = machine.reg_read(UC_ARM_REG_R0)
                value = machine.reg_read(UC_ARM_REG_R1) & 0xFF
                count = machine.reg_read(UC_ARM_REG_R2)
                machine.mem_write(destination, bytes([value]) * count)
                return_from_service(machine, destination)
            elif address == open_service:
                path = machine.reg_read(UC_ARM_REG_R1)
                handle_out = machine.reg_read(UC_ARM_REG_R3)
                events.append(("open", path, machine.reg_read(UC_ARM_REG_R2)))
                machine.mem_write(handle_out, pack("<I", 0x1234))
                return_from_service(machine, 1)
            elif address == read_service:
                target = machine.reg_read(UC_ARM_REG_R2)
                count = machine.reg_read(UC_ARM_REG_R3)
                events.append(("read", machine.reg_read(UC_ARM_REG_R1), target, count))
                machine.mem_write(target, b"Z" * count)
                return_from_service(machine, 1)
            elif address == close_service:
                events.append(("close", machine.reg_read(UC_ARM_REG_R1),
                               machine.reg_read(UC_ARM_REG_R2)))
                return_from_service(machine, 1)

        uc.hook_add(UC_HOOK_CODE, hook)
        uc.reg_write(UC_ARM_REG_SP, stack)
        uc.reg_write(UC_ARM_REG_LR, stop)
        uc.reg_write(UC_ARM_REG_R0, first_path)
        uc.reg_write(UC_ARM_REG_R1, second_path)
        uc.reg_write(UC_ARM_REG_R2, buffer)
        uc.reg_write(UC_ARM_REG_R3, 32)
        uc.emu_start(reader, stop, count=1000)
        require(uc.reg_read(UC_ARM_REG_PC) == stop, "file reader return")
        require([event[0] for event in events] == ["open", "read", "close"],
                "file service sequence")
        require(events[0][1] == first_path and events[0][1] != second_path,
                "reader path argument")
        require(events[1][3] == 32 and bytes(uc.mem_read(buffer, 32)) == b"Z" * 32,
                "reader byte count")
        results.append(uc.reg_read(UC_ARM_REG_R0))

    return {
        "matched_casefolded_suffix_pairs": len(pairs),
        "executed_cases": len(results),
        "service_sequence": ["open", "read", "close"],
        "open_uses_first_path_argument": len(results),
        "second_path_argument_not_forwarded_to_open": len(results),
        "requested_bytes_each": 32,
        "successful_returns": sum(value == 0 for value in results),
        "scope": "Original reader instructions with modeled file services; no storage or camera access.",
    }


def verify(decoded):
    rtos = _rtos(decoded)
    rows = _path_rows(rtos)
    paths = dict(rows)
    require(len(rows) == len(paths) == len(set(paths.values())),
            "unique path literals")

    aligned = _aligned_pointer_references(rtos, paths)
    pairs = _mov_pairs(rtos, paths)
    immediate_paths = {value for _, _, value in pairs}
    aligned_paths = set(aligned)
    require(not aligned_paths & immediate_paths, "disjoint reference sets")

    observed = sorted({chr(path[0]) for path in paths.values()})
    extra = [drive for drive in observed if drive not in FDRV_DRIVES]
    report_order = list(FDRV_DRIVES) + extra
    by_drive = {}
    for drive in report_order:
        selected = [path for _, path in rows if path[0] == ord(drive)]
        by_drive[drive] = {
            "path_literals": len(selected),
            "root": sum(path.count(b"\\") == 1 for path in selected),
            "nested": sum(path.count(b"\\") > 1 for path in selected),
            "extensions": dict(sorted(Counter(_extension(path) for path in selected).items())),
        }

    locations = sorted(location for refs in aligned.values() for location in refs)
    groups = []
    for location in locations:
        if not groups or location - groups[-1][-1] > 32:
            groups.append([location])
        else:
            groups[-1].append(location)

    result = {
        "decoded_sha256": DECODED_SHA,
        "rtos_sha256": RTOS_SHA,
        "drives_in_fdrvpara_order": list(FDRV_DRIVES),
        "observed_drive_letters": observed,
        "drive_letters_not_in_fdrvpara": extra,
        "path_literals": len(paths),
        "by_drive": by_drive,
        "aligned_pointer_words": {
            "references": sum(len(refs) for refs in aligned.values()),
            "unique_paths": len(aligned_paths),
            "by_drive": _drive_counts(aligned_paths, paths, report_order),
            "location_group_sizes": [len(group) for group in groups],
        },
        "movw_movt": {
            "references": len(pairs),
            "unique_paths": len(immediate_paths),
            "by_drive_references": _drive_counts((value for _, _, value in pairs), paths,
                                                  report_order),
            "by_drive_unique_paths": _drive_counts(immediate_paths, paths, report_order),
        },
        "direct_reference_union": {
            "unique_paths": len(aligned_paths | immediate_paths),
            "by_drive": _drive_counts(aligned_paths | immediate_paths, paths, report_order),
            "not_in_two_censuses": len(set(paths) - aligned_paths - immediate_paths),
        },
        "paired_reader_probe": _probe_file_reader(rtos, _paired_paths(rows, "C", "E")),
        "scope": (
            "Aggregate NUL-terminated ASCII literals, two direct static reference forms and one "
            "original reader with modeled file services. String presence or modeled execution does "
            "not prove mounting, file existence, access frequency, physical volume mapping or camera "
            "behavior; computed and metadata-relative references remain possible."
        ),
    }

    require(result["path_literals"] == 481, "path literal count")
    require(observed == list("ABCEFHIRW"), "observed drive letters")
    require(extra == list("CIW"), "non-FDRVPARA drive letters")
    require([by_drive[d]["path_literals"] for d in report_order]
            == [0, 33, 21, 198, 1, 0, 1, 4, 218, 4, 1], "drive counts")
    require(result["aligned_pointer_words"]["unique_paths"] == 247,
            "aligned reference paths")
    require(result["aligned_pointer_words"]["location_group_sizes"]
            == [12, 13, 2, 1, 2, 214, 3],
            "aligned pointer groups")
    require((result["movw_movt"]["references"], result["movw_movt"]["unique_paths"])
            == (282, 212), "MOVW/MOVT references")
    require(result["direct_reference_union"]["unique_paths"] == 459,
            "direct reference union")
    require(result["paired_reader_probe"]["executed_cases"] == 12,
            "paired reader cases")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("decoded", type=Path, help="local decoded.bin (not distributed)")
    parser.add_argument("--compare", type=Path, help="compare with a published aggregate JSON file")
    args = parser.parse_args()
    result = verify(args.decoded.read_bytes())
    if args.compare:
        expected = json.loads(args.compare.read_text(encoding="utf-8"))["drive_path_namespace"]
        require(result == expected, "published aggregate comparison")
        print("K-3 III 2.20 drive path namespace aggregates matched")
    else:
        print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()

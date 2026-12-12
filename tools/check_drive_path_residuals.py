"""Classify path literals outside two direct-reference censuses.

The report contains counts and modeled service events only.  It deliberately
omits path text, filenames, directories and extracted firmware resources.
"""
import argparse
from collections import Counter
import json
from pathlib import Path
import re
from struct import pack, unpack_from
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from tools import check_drive_path_namespace as namespace


FORMAT_RE = re.compile(rb"%(?:[-+ #0]*\d*(?:\.\d+)?)?[A-Za-z]")


def require(ok, label):
    if not ok:
        raise ValueError("drive path residuals: " + label)


def all_mov_pairs(rtos):
    """Return bounded A32 MOVW/MOVT values, including interior addresses."""
    last_low = {}
    pairs = []
    for offset in range(0, len(rtos) - 3, 4):
        word = unpack_from("<I", rtos, offset)[0]
        opcode = word & 0x0FF00000
        if opcode not in (0x03000000, 0x03400000):
            continue
        address = namespace.RTOS_BASE + offset
        register = (word >> 12) & 0xF
        immediate = ((word >> 4) & 0xF000) | (word & 0xFFF)
        if opcode == 0x03000000:
            last_low[register] = (address, immediate)
        elif register in last_low and address - last_low[register][0] <= 48:
            low_address, low = last_low[register]
            pairs.append((low_address, address, (immediate << 16) | low))
    return pairs


def probe_extra_drive_transfer(rtos, path_address):
    """Run one original basic block with modeled file services."""
    from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_ARM, Uc
    from unicorn.arm_const import (UC_ARM_REG_CPSR, UC_ARM_REG_LR, UC_ARM_REG_PC,
                                   UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2,
                                   UC_ARM_REG_R3, UC_ARM_REG_R8, UC_ARM_REG_R10,
                                   UC_ARM_REG_R11, UC_ARM_REG_SP,
                                   UC_CPU_ARM_CORTEX_A15)

    frame, file_object, vtable = 0x10020000, 0x10020100, 0x10020200
    source, stack, stop = 0x10021000, 0x1004E000, 0x1004F000
    open_service, close_service, transfer_service = 0x10022000, 0x10022004, 0x10022008
    start, end = 0x52551E80, 0x52551EE8
    transfer_bytes = 37

    uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    uc.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_A15)
    uc.mem_map(namespace.RTOS_BASE, (len(rtos) + 0xFFF) & ~0xFFF)
    uc.mem_map(0x10000000, 0x60000)
    uc.mem_write(namespace.RTOS_BASE, rtos)
    uc.mem_write(file_object, pack("<I", vtable))
    uc.mem_write(vtable + 0x20, pack("<I", open_service))
    uc.mem_write(vtable + 0x24, pack("<I", close_service))
    uc.mem_write(vtable + 0x2C, pack("<I", transfer_service))
    uc.mem_write(frame - 0x98, pack("<I", source))
    uc.mem_write(frame - 0x88, pack("<I", transfer_bytes))
    uc.mem_write(source, bytes(range(transfer_bytes)))
    events = []

    def return_from_service(machine, value=1):
        machine.reg_write(UC_ARM_REG_R0, value)
        machine.reg_write(UC_ARM_REG_PC, machine.reg_read(UC_ARM_REG_LR))

    def hook(machine, address, size, data):
        if address == end or address == stop:
            machine.emu_stop()
        elif address == open_service:
            events.append(("open", machine.reg_read(UC_ARM_REG_R1),
                           machine.reg_read(UC_ARM_REG_R2)))
            machine.mem_write(machine.reg_read(UC_ARM_REG_R3), pack("<I", 0x5678))
            return_from_service(machine)
        elif address == transfer_service:
            events.append(("transfer", machine.reg_read(UC_ARM_REG_R1),
                           machine.reg_read(UC_ARM_REG_R2), machine.reg_read(UC_ARM_REG_R3)))
            return_from_service(machine)
        elif address == close_service:
            events.append(("close", machine.reg_read(UC_ARM_REG_R1),
                           machine.reg_read(UC_ARM_REG_R2)))
            return_from_service(machine)
        elif address == 0x530F26A4:
            return_from_service(machine, 0)

    uc.hook_add(UC_HOOK_CODE, hook)
    uc.reg_write(UC_ARM_REG_CPSR, 0x10)
    uc.reg_write(UC_ARM_REG_SP, stack)
    uc.reg_write(UC_ARM_REG_LR, stop)
    uc.reg_write(UC_ARM_REG_R8, file_object)
    uc.reg_write(UC_ARM_REG_R10, 0)
    uc.reg_write(UC_ARM_REG_R11, frame)
    uc.emu_start(start, end, count=200)

    require(uc.reg_read(UC_ARM_REG_PC) == end, "basic-block return")
    require([event[0] for event in events] == ["open", "transfer", "close"],
            "service sequence")
    require(events[0][1:] == (path_address, 0), "open arguments")
    require(events[1][1:] == (0x5678, source, transfer_bytes), "transfer arguments")
    require(events[2][1:] == (0x5678, 0), "close arguments")
    return {
        "executed_basic_blocks": 1,
        "service_sequence": ["open", "transfer_vslot_0x2c", "close"],
        "open_uses_extra_drive_literal": True,
        "open_mode": 0,
        "transfer_uses_modeled_handle_source_and_count": True,
        "close_uses_modeled_handle": True,
        "scope": (
            "Original basic-block instructions with modeled services. Direct entry does not prove "
            "surrounding-handler reachability, mounting, file existence or camera behavior."
        ),
    }


def verify(decoded):
    rtos = namespace._rtos(decoded)
    rows = namespace._path_rows(rtos)
    paths = dict(rows)
    aligned = set(namespace._aligned_pointer_references(rtos, paths))
    immediate = {value for _, _, value in namespace._mov_pairs(rtos, paths)}
    residual = set(paths) - aligned - immediate
    all_pairs = all_mov_pairs(rtos)
    counts = Counter()
    specifiers = Counter()
    interior = Counter()
    for address in residual:
        path = paths[address]
        drive = chr(path[0])
        found = FORMAT_RE.findall(path)
        counts[(drive, "format_templates" if found else "fixed_literals")] += 1
        specifiers[drive] += len(found)
        interior[drive] += any(address < value < address + len(path)
                               for _, _, value in all_pairs)

    shape = {
        drive: {
            "format_templates": counts[(drive, "format_templates")],
            "fixed_literals": counts[(drive, "fixed_literals")],
            "format_specifiers": specifiers[drive],
            "paths_with_interior_movw_movt_value": interior[drive],
        }
        for drive in sorted({chr(paths[address][0]) for address in residual})
    }
    extra_path = next(address for address, path in rows if path[0] == ord("W"))
    result = {
        "source": "verified K-3 Mark III 2.20 decoded image; firmware bytes are not distributed",
        "paths_outside_two_direct_reference_censuses": len(residual),
        "by_drive_and_literal_shape": shape,
        "paths_with_interior_movw_movt_value": sum(interior.values()),
        "single_extra_drive_transfer_probe": probe_extra_drive_transfer(rtos, extra_path),
        "scope": (
            "Counts and modeled argument flow only. No path text, file content, extracted resource "
            "or camera/storage operation is included."
        ),
    }
    require(len(residual) == 22, "residual path count")
    require(shape == {
        "A": {"format_templates": 0, "fixed_literals": 1, "format_specifiers": 0,
              "paths_with_interior_movw_movt_value": 0},
        "C": {"format_templates": 16, "fixed_literals": 1, "format_specifiers": 18,
              "paths_with_interior_movw_movt_value": 1},
        "I": {"format_templates": 4, "fixed_literals": 0, "format_specifiers": 4,
              "paths_with_interior_movw_movt_value": 1},
    }, "literal shapes")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("decoded", type=Path, help="local decoded.bin (not distributed)")
    parser.add_argument("--compare", type=Path, help="compare with public aggregate JSON")
    args = parser.parse_args()
    result = verify(args.decoded.read_bytes())
    if args.compare:
        require(result == json.loads(args.compare.read_text(encoding="utf-8")),
                "published aggregate comparison")
        print("K-3 III 2.20 residual drive-path evidence matched")
    else:
        print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()

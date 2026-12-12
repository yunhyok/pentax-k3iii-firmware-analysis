"""Verify which adjustment work areas RTOS activates during manager startup.

The original AdjustManager row initializer, virtual startup method, load gate
and invalid-payload policy are executed.  Resource getters, locking, storage
loading, record salvage and rebuilding are modeled so that their call order
and branch conditions can be observed without media or a camera.
"""
import argparse
import hashlib
import json
from pathlib import Path
from struct import pack, unpack
import sys

from check_parameter_records import require

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from inspect_firmware import named_records


DECODED_SHA = "7ff301d585ef7adcd620a15575faa39b4227cc5a27eaa8d754efe50f667a30f9"
RTOS_SHA = "342d2f35405e8daf1797dfe431d2e4aa70f4b52a2c242a29df48206672f1dfb4"
RTOS_BASE = 0x52500000
DATA_TARGET = 0x54500000
DATA_BYTES = 0x65A80
SLOTS = 0x54525578
ADJUST = 0x10020000
STACK = 0x1004E000
STOP = 0x1004F000

FUNCTIONS = {
    "row_initializer": (0x52EAB208, 0x52EAB364),
    "startup_virtual": (0x52EAD0EC, 0x52EAD14C),
    "load_gate": (0x52EAD0A8, 0x52EAD0EC),
    "invalid_payload_policy": (0x52EACE24, 0x52EACE7C),
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def _rtos(decoded):
    require(sha(decoded) == DECODED_SHA, "decoded image SHA-256")
    records, _ = named_records(decoded)
    row = next(item for item in records if item["name"] == "RTOS")
    rtos = decoded[row["payload_offset"]:row["payload_offset"] + row["size"]]
    require(sha(rtos) == RTOS_SHA, "RTOS SHA-256")
    return rtos


def _machine(rtos):
    from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_ARM, Uc
    from unicorn.arm_const import UC_ARM_REG_CPSR, UC_CPU_ARM_CORTEX_A15

    u = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    u.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_A15)
    u.mem_map(RTOS_BASE, (len(rtos) + 0xFFF) & ~0xFFF)
    u.mem_map(DATA_TARGET, 0x70000)
    u.mem_map(0x10000000, 0x60000)
    u.mem_write(RTOS_BASE, rtos)
    u.reg_write(UC_ARM_REG_CPSR, 0x10)
    return u, UC_HOOK_CODE


def _return(u, value):
    from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0

    u.reg_write(UC_ARM_REG_R0, value & 0xFFFFFFFF)
    u.reg_write(UC_ARM_REG_PC, u.reg_read(UC_ARM_REG_LR))


def _call(u, start, r0=ADJUST, r1=0, limit=10000):
    from unicorn.arm_const import (UC_ARM_REG_FP, UC_ARM_REG_LR, UC_ARM_REG_PC,
                                   UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_SP)

    u.reg_write(UC_ARM_REG_SP, STACK)
    u.reg_write(UC_ARM_REG_FP, STACK)
    u.reg_write(UC_ARM_REG_LR, STOP)
    u.reg_write(UC_ARM_REG_R0, r0)
    u.reg_write(UC_ARM_REG_R1, r1)
    u.emu_start(start, STOP, count=limit)
    require(u.reg_read(UC_ARM_REG_PC) == STOP, f"function {start:#x} return")
    return u.reg_read(UC_ARM_REG_R0)


def _slot_rows(u):
    rows = []
    for index in range(14):
        name_pointer, length, base, marker = unpack(
            "<4I", bytes(u.mem_read(SLOTS + index * 16, 16)))
        raw = bytes(u.mem_read(name_pointer, 64)).split(b"\0", 1)[0]
        rows.append({"slot": index, "name": raw.decode("ascii"), "bytes": length,
                     "base": hex(base), "marker": hex(marker)})
    return rows


def _layout(rtos):
    from unicorn.arm_const import (UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0,
                                   UC_ARM_REG_R1, UC_ARM_REG_R4, UC_ARM_REG_R5,
                                   UC_ARM_REG_R7, UC_ARM_REG_R8, UC_ARM_REG_R9,
                                   UC_ARM_REG_SP)

    u, hook_type = _machine(rtos)
    u.mem_write(ADJUST, bytes(0x600))

    def hook(uc, address, size, data):
        if address == STOP:
            uc.emu_stop()
        elif address == 0x52FF8DE4:  # resource base getter
            slot = uc.reg_read(UC_ARM_REG_R1)
            _return(uc, unpack("<I", bytes(uc.mem_read(SLOTS + slot * 16 + 8, 4)))[0])
        elif address == 0x52FF8DD0:  # resource length getter
            slot = uc.reg_read(UC_ARM_REG_R1)
            _return(uc, unpack("<I", bytes(uc.mem_read(SLOTS + slot * 16 + 4, 4)))[0])

    u.hook_add(hook_type, hook)
    u.reg_write(UC_ARM_REG_SP, STACK)
    u.emu_start(0x5250038C, 0x525003A8, count=100000)
    slots = _slot_rows(u)

    for register, value in ((UC_ARM_REG_R4, ADJUST), (UC_ARM_REG_R5, 0),
                            (UC_ARM_REG_R7, 10), (UC_ARM_REG_R8, 1),
                            (UC_ARM_REG_R9, 13)):
        u.reg_write(register, value)
    u.emu_start(FUNCTIONS["row_initializer"][0], FUNCTIONS["row_initializer"][1],
                count=1000)
    require(u.reg_read(UC_ARM_REG_PC) == FUNCTIONS["row_initializer"][1],
            "adjustment row initializer completion")

    rows = []
    for local in range(4):
        address = ADJUST + 0x41C + local * 0x20
        storage_index, slot, base, length = unpack(
            "<4I", bytes(u.mem_read(address, 16)))
        enabled, resolved, dirty = bytes(u.mem_read(address + 0x1C, 3))
        source = slots[slot]
        require((base, length) == (int(source["base"], 16), source["bytes"]),
                "row/resource identity")
        rows.append({"local_index": local, "storage_index": storage_index,
                     "resource_slot": slot, "name": source["name"],
                     "base": source["base"], "bytes": length,
                     "startup_enabled": bool(enabled),
                     "resolved_initial": bool(resolved), "dirty_initial": bool(dirty)})
    require([row["startup_enabled"] for row in rows] == [True, False, False, True],
            "startup-enable defaults")
    return rows, bytes(u.mem_read(ADJUST, 0x600))


def _startup_route(rtos, manager):
    from unicorn.arm_const import UC_ARM_REG_R1

    u, hook_type = _machine(rtos)
    u.mem_write(ADJUST, manager)
    events = []

    def hook(uc, address, size, data):
        if address == STOP:
            uc.emu_stop()
        elif address == 0x52EAC0E0:
            events.append({"operation": "measure", "local_index": uc.reg_read(UC_ARM_REG_R1)})
            _return(uc, 0)
        elif address == 0x52EAD0A8:
            events.append({"operation": "load_validate", "local_index": uc.reg_read(UC_ARM_REG_R1)})
            _return(uc, 1)
        elif address in (0x530F1A68, 0x530F1BBC):
            _return(uc, 0)

    u.hook_add(hook_type, hook)
    result = _call(u, FUNCTIONS["startup_virtual"][0])
    require(events == [
        {"operation": "measure", "local_index": 0},
        {"operation": "load_validate", "local_index": 0},
        {"operation": "measure", "local_index": 1},
        {"operation": "measure", "local_index": 2},
        {"operation": "measure", "local_index": 3},
        {"operation": "load_validate", "local_index": 3},
    ] and result == 1, "startup route")
    return {"events": events, "return": result}


def _load_gate_cases(rtos, manager):
    from unicorn.arm_const import UC_ARM_REG_R1

    fixtures = (
        ("resource_not_ready", 0, 0, 1),
        ("already_resolved", 1, 1, 1),
        ("newly_validated", 1, 0, 1),
    )
    rows = []
    for label, load_result, initial_resolved, validation_result in fixtures:
        u, hook_type = _machine(rtos)
        u.mem_write(ADJUST, manager)
        u.mem_write(ADJUST + 0x41C + 0x1D, bytes([initial_resolved]))
        calls = []

        def hook(uc, address, size, data):
            if address == STOP:
                uc.emu_stop()
            elif address == 0x52EAC504:
                calls.append("resource_load")
                _return(uc, load_result)
            elif address == 0x52EACE24:
                calls.append("payload_policy")
                _return(uc, validation_result)

        u.hook_add(hook_type, hook)
        result = _call(u, FUNCTIONS["load_gate"][0], r1=0)
        rows.append({"case": label, "resource_load_result": bool(load_result),
                     "resolved_before": bool(initial_resolved), "calls": calls,
                     "return": bool(result)})
    require(rows[0]["calls"] == ["resource_load"] and not rows[0]["return"],
            "resource-not-ready gate")
    require(rows[1]["calls"] == ["resource_load"] and rows[1]["return"],
            "already-resolved gate")
    require(rows[2]["calls"] == ["resource_load", "payload_policy"] and rows[2]["return"],
            "new validation gate")
    return rows


def _invalid_policy_cases(rtos, manager):
    from unicorn.arm_const import UC_ARM_REG_R1

    rows = []
    for valid in (True, False):
        for local in range(4):
            u, hook_type = _machine(rtos)
            u.mem_write(ADJUST, manager)
            calls = []

            def hook(uc, address, size, data):
                if address == STOP:
                    uc.emu_stop()
                elif address == 0x52EAC25C:
                    calls.append("validate")
                    _return(uc, int(valid))
                elif address == 0x52EACCDC:
                    calls.append("salvage_records")
                    _return(uc, 1)
                elif address == 0x52EAC814:
                    calls.append("rebuild_and_store")
                    _return(uc, 1)

            u.hook_add(hook_type, hook)
            result = _call(u, FUNCTIONS["invalid_payload_policy"][0], r1=local)
            resolved = bytes(u.mem_read(ADJUST + 0x41C + local * 0x20 + 0x1D, 1))[0]
            rows.append({"local_index": local, "payload_valid": valid, "calls": calls,
                         "resolved_after": bool(resolved), "return": bool(result)})

    valid_rows, invalid_rows = rows[:4], rows[4:]
    require(all(row["calls"] == ["validate"] for row in valid_rows),
            "valid payload bypasses recovery")
    require([row["calls"] for row in invalid_rows] == [
        ["validate", "rebuild_and_store"],
        ["validate", "rebuild_and_store"],
        ["validate", "rebuild_and_store"],
        ["validate", "salvage_records", "rebuild_and_store"],
    ], "invalid payload recovery policy")
    require(all(row["resolved_after"] and row["return"] for row in rows),
            "modeled successful resolution")
    return rows


def verify(decoded: bytes) -> dict:
    rtos = _rtos(decoded)
    rows, manager = _layout(rtos)
    class_name = rtos[0x13E6258:0x13E6268].split(b"\0", 1)[0].decode("ascii")
    vtable_method = unpack("<I", rtos[0x13E624C:0x13E6250])[0]
    require(class_name == "13AdjustManager" and vtable_method == 0x52EAD0EC,
            "AdjustManager startup vtable entry")
    functions = {}
    for label, (start, end) in FUNCTIONS.items():
        functions[label] = {"start": hex(start), "end": hex(end),
                            "sha256": sha(rtos[start - RTOS_BASE:end - RTOS_BASE])}
    return {
        "rtos_sha256": RTOS_SHA,
        "class": {"rtti_name": class_name, "vtable": "0x538e623c",
                  "startup_slot": "+0x0c", "startup_method": hex(vtable_method)},
        "functions": functions,
        "rows": rows,
        "startup_route": _startup_route(rtos, manager),
        "load_gate_cases": _load_gate_cases(rtos, manager),
        "payload_policy_cases": _invalid_policy_cases(rtos, manager),
        "scope": "Original RTOS row initializer, AdjustManager virtual startup, resource-load gate "
                 "and payload-policy branches. Resource getters, locks, media load, per-record salvage "
                 "and rebuild/store calls are modeled. This proves that normal manager startup measures "
                 "all four work areas but activates only local 0 BootAdjustWork and local 3 "
                 "ModifiableAdjustWork. It does not observe media bytes, registered adjustment-object "
                 "effects, persistence, authentication, reset or camera behavior.",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("decoded", type=Path, help="local decoded.bin (not distributed)")
    args = parser.parse_args()
    try:
        result = verify(args.decoded.read_bytes())
    except (OSError, ValueError) as error:
        parser.error(str(error))
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()

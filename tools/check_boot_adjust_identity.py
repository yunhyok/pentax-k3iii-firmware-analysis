"""Join BOOT indices 10/13 to the two named RTOS adjustment work areas.

Original RTOS startup, PARTPARA layout, AdjustManager binding/header code and
the complete original BOOT cold loader are executed.  Storage and diagnostics
are modeled; adjustment payload bytes and persisted descriptor lengths are
synthetic.  No device, firmware write, reset, authentication or target handoff
is performed.
"""
import argparse
import hashlib
import json
from pathlib import Path
from struct import pack, unpack, unpack_from
import sys

from check_parameter_records import require

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from inspect_firmware import named_records


DECODED_SHA = "7ff301d585ef7adcd620a15575faa39b4227cc5a27eaa8d754efe50f667a30f9"
RTOS_SHA = "342d2f35405e8daf1797dfe431d2e4aa70f4b52a2c242a29df48206672f1dfb4"
BOOT_SHA = "0a9c086818b9d6e7531b93710c2cab2782c7f2c32bb5b1c26e3b5b5b69695900"
PARTPARA_SHA = "2c202527871d2ef6677c2daf52a12f9c701c29296727fb5d4ee9d05e298e44bb"

RTOS_BASE = 0x52500000
BOOT_BASE = 0x50B00000
DATA_SOURCE = 0x53CE7D40
DATA_TARGET = 0x54500000
DATA_BYTES = 0x65A80
SLOTS = 0x54525578
TABLE = 0x50B70100
TABLE_BYTES = 0x10E00
MEDIA = 0x18004000
READY = 0xA55A5AA5
STOP = 0x1004F000
STACK = 0x1004E000
CONTEXT = 0x10001000
STORAGE = 0x10002000
DRIVER = 0x10003000
VTABLE = 0x10004000
PART = 0x10010000
ADJUST = 0x10020000
RESOURCE_MANAGER = 0x10021000
LOADED = (1, 3, 10, 13, 5, 6)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def _records(decoded):
    records, _ = named_records(decoded)
    by_name = {row["name"]: row for row in records}

    def payload(name):
        row = by_name[name]
        return decoded[row["payload_offset"]:row["payload_offset"] + row["size"]]

    rtos, boot, partpara = payload("RTOS"), payload("BOOT"), payload("PARTPARA")
    require(sha(rtos) == RTOS_SHA, "RTOS SHA-256")
    require(sha(boot) == BOOT_SHA, "BOOT SHA-256")
    require(sha(partpara) == PARTPARA_SHA, "PARTPARA SHA-256")
    return rtos, boot, partpara


def _c_string(u, address, limit=64):
    raw = bytes(u.mem_read(address, limit))
    return raw.split(b"\0", 1)[0].decode("ascii")


def _rtos_bindings(rtos, partpara):
    from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_ARM, Uc
    from unicorn.arm_const import (UC_ARM_REG_CPSR, UC_ARM_REG_FP, UC_ARM_REG_LR,
                                   UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_R1,
                                   UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R4,
                                   UC_ARM_REG_R5, UC_ARM_REG_R7, UC_ARM_REG_R8,
                                   UC_ARM_REG_R9, UC_ARM_REG_SP,
                                   UC_CPU_ARM_CORTEX_A15)

    u = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    u.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_A15)
    for address, size in ((RTOS_BASE, (len(rtos) + 0xFFF) & ~0xFFF),
                          (DATA_TARGET, 0x70000), (0x50B70000, 0x40000),
                          (0x50AD0000, 0x10000),
                          (0x51FA0000, 0x130000), (0x10000000, 0x50000)):
        u.mem_map(address, size)
    u.mem_write(RTOS_BASE, rtos)

    captures = []

    def ret(value):
        u.reg_write(UC_ARM_REG_R0, value & 0xFFFFFFFF)
        u.reg_write(UC_ARM_REG_PC, u.reg_read(UC_ARM_REG_LR))

    def hook(uc, address, size, data):
        if address == STOP:
            uc.emu_stop()
            return
        if address == 0x530FCED4:  # diagnostic
            ret(0)
        elif address == 0x532974A8:  # ceil(byte length / 512)
            length = u.reg_read(UC_ARM_REG_R1)
            ret((length + 511) // 512)
        elif address == 0x532971DC:  # block-size getter
            ret(512)
        elif address == 0x526AAC80:  # memcpy used by adjustment header writer
            destination = u.reg_read(UC_ARM_REG_R0)
            source = u.reg_read(UC_ARM_REG_R1)
            count = u.reg_read(UC_ARM_REG_R2)
            u.mem_write(destination, bytes(u.mem_read(source, count)))
            ret(destination)
        elif address == 0x526ACBF4:  # four-byte tag comparison in validator
            left = u.reg_read(UC_ARM_REG_R0)
            right = u.reg_read(UC_ARM_REG_R1)
            count = u.reg_read(UC_ARM_REG_R2)
            a, b = bytes(u.mem_read(left, count)), bytes(u.mem_read(right, count))
            ret((a > b) - (a < b))
        elif address == 0x52FF586C:  # modeled adjustment storage write
            captures.append({"storage_index": u.reg_read(UC_ARM_REG_R1),
                             "bytes": u.reg_read(UC_ARM_REG_R2),
                             "source": u.reg_read(UC_ARM_REG_R3)})
            ret(1)
        elif address == 0x52FF5818:  # modeled partition-table commit
            ret(1)

    u.hook_add(UC_HOOK_CODE, hook)
    u.reg_write(UC_ARM_REG_CPSR, 0x10)
    u.reg_write(UC_ARM_REG_SP, STACK)

    # Execute the original initialized-data copy loop.  Its literal inputs are
    # source 0x53ce7d40, target 0x54500000 and length 0x65a80.
    u.emu_start(0x5250038C, 0x525003A8, count=100000)
    require(bytes(u.mem_read(DATA_TARGET, DATA_BYTES)) ==
            bytes(u.mem_read(DATA_SOURCE, DATA_BYTES)), "RTOS initialized-data copy")

    slots = []
    for index in range(14):
        name_pointer, length, base, marker = unpack(
            "<4I", bytes(u.mem_read(SLOTS + index * 16, 16)))
        slots.append({"slot": index, "name": _c_string(u, name_pointer),
                      "bytes": length, "base": hex(base), "marker": hex(marker)})

    # Execute the original PARTPARA layout function into a synthetic bank-0
    # table.  Only driver block-size/ceil and diagnostics are modeled.
    u.mem_write(PART, partpara)
    u.mem_write(TABLE, bytes(TABLE_BYTES))
    u.mem_write(CONTEXT, bytes(0x100))
    u.mem_write(STORAGE, bytes(0x100))
    u.mem_write(DRIVER, bytes(0x100))
    u.mem_write(VTABLE, bytes(0x100))

    def w32(address, value):
        u.mem_write(address, pack("<I", value & 0xFFFFFFFF))

    w32(CONTEXT + 8, DRIVER)
    w32(CONTEXT + 0x40, PART)
    w32(CONTEXT + 0x48, 32)
    w32(CONTEXT + 0x4C, STORAGE)
    w32(STORAGE + 8, DRIVER)
    w32(STORAGE + 0x14, TABLE)
    w32(DRIVER, VTABLE)
    w32(VTABLE + 0x4C, 0x532971DC)
    u.reg_write(UC_ARM_REG_LR, STOP)
    u.reg_write(UC_ARM_REG_R0, CONTEXT)
    u.emu_start(0x52FF1EA8, STOP, count=20000)
    require(u.reg_read(UC_ARM_REG_PC) == STOP, "PARTPARA layout return")

    # Execute the constructor's four binding rows.  This window calls the
    # original slot base/length getters and writes storage indices 10..13.
    u.mem_write(ADJUST, bytes(0x600))
    w32(ADJUST + 0x49C, STORAGE)
    w32(ADJUST + 0x4A0, RESOURCE_MANAGER)
    for register, value in ((UC_ARM_REG_R4, ADJUST), (UC_ARM_REG_R5, 0),
                            (UC_ARM_REG_R7, 10), (UC_ARM_REG_R8, 1),
                            (UC_ARM_REG_R9, 13)):
        u.reg_write(register, value)
    u.emu_start(0x52EAB208, 0x52EAB364, count=1000)

    bindings = []
    for local in range(4):
        row = ADJUST + 0x41C + local * 0x20
        storage_index, slot, buffer, length = unpack(
            "<4I", bytes(u.mem_read(row, 16)))
        slot_row = slots[slot]
        require(buffer == int(slot_row["base"], 16) and length == slot_row["bytes"],
                "AdjustManager binding matches initialized slot")
        bindings.append({"local_index": local, "storage_index": storage_index,
                         "resource_slot": slot, "name": slot_row["name"],
                         "base": hex(buffer), "bytes": length})

    # Run the original adjustment payload producer for the two BOOT-loaded
    # areas.  Payload contents are synthetic zeroes and storage is intercepted.
    producer_rows, validation_rows = [], []

    def call_validator(local):
        u.reg_write(UC_ARM_REG_SP, STACK)
        u.reg_write(UC_ARM_REG_FP, STACK)
        u.reg_write(UC_ARM_REG_LR, STOP)
        u.reg_write(UC_ARM_REG_R0, ADJUST)
        u.reg_write(UC_ARM_REG_R1, local)
        u.emu_start(0x52EAC25C, STOP, count=3000000)
        require(u.reg_read(UC_ARM_REG_PC) == STOP, "adjustment validator completion")
        return u.reg_read(UC_ARM_REG_R0)

    for local in (0, 3):
        binding = bindings[local]
        base, length = int(binding["base"], 16), binding["bytes"]
        u.mem_write(base, bytes(length))
        before = len(captures)
        u.reg_write(UC_ARM_REG_SP, STACK)
        u.reg_write(UC_ARM_REG_FP, STACK)
        u.reg_write(UC_ARM_REG_LR, STOP)
        u.reg_write(UC_ARM_REG_R0, ADJUST)
        u.reg_write(UC_ARM_REG_R1, local)
        u.emu_start(0x52EAC328, STOP, count=3000000)
        require(u.reg_read(UC_ARM_REG_PC) == STOP and len(captures) == before + 1,
                "adjustment payload producer completion")
        call = captures[-1]
        require(call == {"storage_index": binding["storage_index"],
                         "bytes": length, "source": base},
                "adjustment payload storage arguments")
        header = unpack("<4I", bytes(u.mem_read(base, 16)))
        words = unpack(f"<{length // 4}I", bytes(u.mem_read(base, length)))
        require(header[1:] == (local, READY, length), "adjustment payload header")
        require(sum(words) & 0xFFFFFFFF == 0, "adjustment payload checksum")
        producer_rows.append({**binding, "header_local_index": header[1],
                              "marker": hex(header[2]), "checksum_sum32": 0,
                              "storage_write_captured": True})

        require(call_validator(local) == 1, "valid adjustment payload")

        def set_word(offset, value):
            u.mem_write(base + offset, pack("<I", value & 0xFFFFFFFF))

        original = list(header)
        checksum = words[-1]
        cases = []
        set_word(8, READY ^ 1)
        cases.append({"case": "wrong_marker", "accepted": bool(call_validator(local))})
        set_word(8, original[2])
        set_word(12, length - 4)
        cases.append({"case": "wrong_length", "accepted": bool(call_validator(local))})
        set_word(12, original[3])
        set_word(length - 4, checksum + 1)
        cases.append({"case": "wrong_checksum", "accepted": bool(call_validator(local))})
        set_word(length - 4, checksum)

        # Preserve sum32 while changing each field so its direct semantic check
        # can be distinguished from the checksum gate.
        tag = original[0]
        set_word(0, tag ^ 1)
        set_word(length - 4, checksum + (tag - (tag ^ 1)))
        cases.append({"case": "wrong_tag_checksum_repaired",
                      "accepted": bool(call_validator(local))})
        set_word(0, tag)
        set_word(length - 4, checksum)
        other_local = local ^ 1
        set_word(4, other_local)
        set_word(length - 4, checksum + local - other_local)
        cases.append({"case": "different_local_index_checksum_repaired",
                      "accepted": bool(call_validator(local))})
        set_word(4, local)
        set_word(length - 4, checksum)
        require([row["accepted"] for row in cases] == [False, False, False, False, True],
                "adjustment validator boundaries")
        validation_rows.append({"local_index": local,
                                "storage_index": binding["storage_index"],
                                "name": binding["name"], "cases": cases})

    return {"startup_copy": {"start": "0x5250038c", "source": hex(DATA_SOURCE),
                              "destination": hex(DATA_TARGET), "bytes": DATA_BYTES,
                              "copied_sha256": sha(bytes(u.mem_read(DATA_TARGET, DATA_BYTES)))},
            "slots": slots, "adjust_bindings": bindings,
            "adjust_producers": producer_rows, "adjust_validation": validation_rows,
            "table": bytes(u.mem_read(TABLE, TABLE_BYTES))}


def _boot_load(boot, table):
    from unicorn import (UC_ARCH_ARM, UC_HOOK_CODE, UC_HOOK_MEM_INVALID,
                         UC_MODE_ARM, Uc)
    from unicorn.arm_const import (UC_ARM_REG_CPSR, UC_ARM_REG_LR, UC_ARM_REG_PC,
                                   UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2,
                                   UC_ARM_REG_R3, UC_ARM_REG_R12, UC_ARM_REG_SP,
                                   UC_CPU_ARM_CORTEX_A7)

    u = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    u.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_A7)
    for address, size in ((BOOT_BASE, 0x10000), (0x50B70000, 0x20000),
                          (0x50ADF000, 0x1000), (MEDIA, 0x1000),
                          (0x10000000, 0x50000), (0x4FE90000, 0x1000),
                          (0x4FFFF000, 0x1000), (0x1D022000, 0x1000)):
        u.mem_map(address, size)
    u.mem_write(BOOT_BASE, boot)
    u.mem_write(TABLE, table)

    def w32(address, value):
        u.mem_write(address, pack("<I", value & 0xFFFFFFFF))

    w32(MEDIA + 0x40, 0)
    w32(MEDIA + 0x44, 0x100)
    w32(MEDIA + 0x48, 0x200)
    # PARTPARA lays out locations but persisted byte lengths are media state.
    # Seed them from each declared capacity to exercise the non-empty cold path.
    for index in LOADED:
        record = TABLE + index * 0x870
        capacity = unpack("<I", bytes(u.mem_read(record, 4)))[0]
        w32(record + 0x14, capacity)
        w32(record + 0x18, 0)

    calls = []

    def ret(value):
        u.reg_write(UC_ARM_REG_R0, value & 0xFFFFFFFF)
        for register, fill in ((UC_ARM_REG_R1, 0xDEAD0001),
                               (UC_ARM_REG_R2, 0xDEAD0002),
                               (UC_ARM_REG_R3, 0xDEAD0003),
                               (UC_ARM_REG_R12, 0xDEAD000C)):
            u.reg_write(register, fill)
        u.reg_write(UC_ARM_REG_PC, u.reg_read(UC_ARM_REG_LR))

    def hook(uc, address, size, data):
        if address == STOP:
            uc.emu_stop()
            return
        if address in (0x50B03CD4, 0x50B03E68, 0x50B03D90,
                       0x50B01538, 0x50B014B0):
            ret(0)
        elif address == 0x50B04400:
            destination, source, count = [u.reg_read(reg) for reg in
                                           (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2)]
            u.mem_write(destination, bytes(u.mem_read(source, count)))
            ret(destination)
        elif address == 0x50B03F04:
            start, count, destination = [u.reg_read(reg) for reg in
                                          (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2)]
            if start not in (0, 0x100, 0x200):
                index = next(i for i in LOADED
                             if unpack("<I", bytes(u.mem_read(TABLE + i * 0x870 + 0x10, 4)))[0]
                             == start)
                calls.append({"index": index, "lba": hex(start), "blocks": count,
                              "destination": hex(destination)})
            ret(0)

    u.hook_add(UC_HOOK_CODE, hook)
    invalid = []

    def bad_access(uc, access, address, size, value, data):
        invalid.append((u.reg_read(UC_ARM_REG_PC), address, access))
        return False

    u.hook_add(UC_HOOK_MEM_INVALID, bad_access)
    u.reg_write(UC_ARM_REG_CPSR, 0x10)
    u.reg_write(UC_ARM_REG_SP, STACK)
    u.reg_write(UC_ARM_REG_LR, STOP)
    try:
        u.emu_start(0x50B00A48, STOP, count=100000)
    except Exception as error:
        if invalid:
            pc, address, access = invalid[-1]
            raise ValueError(f"unmapped BOOT access {access} at {pc:#x} to {address:#x}") from error
        raise
    require(u.reg_read(UC_ARM_REG_PC) == STOP, "BOOT cold loader return")
    require([row["index"] for row in calls] == list(LOADED), "BOOT load sequence")
    markers = {10: 0x50ADF010, 13: 0x50ADF01C}
    ready = {}
    for index, address in markers.items():
        value = unpack("<I", bytes(u.mem_read(address, 4)))[0]
        require(value == READY, "BOOT adjustment readiness marker")
        ready[index] = {"address": hex(address), "value": hex(value)}
    return {"loads": calls, "adjust_ready_markers": ready,
            "length_fixture": "PARTPARA capacities seeded as persisted byte lengths; block counts left zero"}


def verify(decoded: bytes) -> dict:
    require(sha(decoded) == DECODED_SHA, "decoded image SHA-256")
    rtos, boot, partpara = _records(decoded)
    rtos_result = _rtos_bindings(rtos, partpara)
    boot_result = _boot_load(boot, rtos_result.pop("table"))
    slots = rtos_result["slots"]
    bindings = {row["storage_index"]: row for row in rtos_result["adjust_bindings"]}

    lba = unpack_from("<I", partpara)[0]
    partition_rows = []
    for index in range(32):
        capacity, destination, initial_count, entry = unpack_from(
            "<4I", partpara, 4 + 16 * index)
        if index in (10, 13):
            binding = bindings[index]
            slot = slots[binding["resource_slot"]]
            require(capacity == binding["bytes"] == slot["bytes"] and
                    destination == int(binding["base"], 16) == int(slot["base"], 16),
                    "PARTPARA/AdjustManager/resource-slot identity")
            load = next(row for row in boot_result["loads"] if row["index"] == index)
            require(load["destination"] == binding["base"], "BOOT destination identity")
            partition_rows.append({"partition_index": index, "initial_lba": hex(lba),
                                   "capacity": capacity, "destination": hex(destination),
                                   "resource_slot": binding["resource_slot"],
                                   "name": binding["name"],
                                   "adjust_local_index": binding["local_index"],
                                   "producer": "0x52eac328",
                                   "consumer": "0x50b00a48",
                                   "ready_marker": boot_result["adjust_ready_markers"][index]})
        lba = (lba + (capacity + 511) // 512) & 0xFFFFFFFF
    require([row["name"] for row in partition_rows] ==
            ["BootAdjustWork", "ModifiableAdjustWork"], "resolved adjustment names")
    return {"rtos_startup_copy": rtos_result["startup_copy"],
            "partition_identities": partition_rows,
            "adjust_producers": rtos_result["adjust_producers"],
            "adjust_validation": rtos_result["adjust_validation"],
            "boot_loads": boot_result["loads"],
            "boot_length_fixture": boot_result["length_fixture"],
            "scope": "Original RTOS initialized-data copy, PARTPARA layout, AdjustManager "
                     "binding, payload-header producer and validator plus complete original BOOT cold loader. "
                     "Synthetic adjustment bytes, persisted lengths, diagnostics and storage returns. "
                     "This resolves software-owned names and producer/consumer indices; it does not "
                     "observe media contents, reset persistence, authentication, target execution or camera boot."}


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

"""Trace the K-3 III 2.20 BOOT resource-load order in original code.

The decoded carrier is read-only.  Original RTOS dispatch and the complete cold
BOOT loader run with synthetic RAM and modeled storage/status calls.  No camera,
physical media, reset, authentication or handoff target is executed.
"""
import argparse
import hashlib
import json
from pathlib import Path
from struct import pack, unpack_from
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
TABLE = 0x50B70100
MEDIA = 0x18004000
STACK = 0x1000F000
STOP = 0x1000FFF0
SOURCE = 0x10001000
CONTEXT = 0x10002000
RECORD_STRIDE = 0x870
BANK_STRIDE = 0x434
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
    return records, rtos, boot, partpara


def _dispatch_kind4(rtos, records):
    from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_ARM, Uc
    from unicorn.arm_const import (UC_ARM_REG_CPSR, UC_ARM_REG_FP, UC_ARM_REG_LR,
                                   UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_R1,
                                   UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R4,
                                   UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R9,
                                   UC_ARM_REG_SP, UC_CPU_ARM_CORTEX_A7)

    rows = []
    for record in (row for row in records if row["kind"] == 4):
        u = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        u.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_A7)
        u.mem_map(RTOS_BASE, (len(rtos) + 0xFFF) & ~0xFFF)
        u.mem_map(0x10000000, 0x10000)
        u.mem_write(RTOS_BASE, rtos)
        header = pack("<8sHHI", record["name"].encode().ljust(8, b"\0"),
                      record["kind"], record["index"], record["size"])
        u.mem_write(SOURCE, header)
        u.mem_write(CONTEXT + 0x48, pack("<I", 32))

        def stop(uc, address, size, data):
            if address == 0x52FF225C:
                uc.emu_stop()

        u.hook_add(UC_HOOK_CODE, stop)
        u.reg_write(UC_ARM_REG_CPSR, 0x10)
        u.reg_write(UC_ARM_REG_SP, STACK)
        u.reg_write(UC_ARM_REG_FP, STACK + 0x100)
        u.reg_write(UC_ARM_REG_LR, STOP)
        u.reg_write(UC_ARM_REG_R4, record["size"] + 16)
        u.reg_write(UC_ARM_REG_R5, SOURCE)
        u.reg_write(UC_ARM_REG_R6, CONTEXT)
        u.reg_write(UC_ARM_REG_R9, 1)
        u.emu_start(0x52FF2A24, STOP, count=100)
        require(u.reg_read(UC_ARM_REG_PC) == 0x52FF225C, "kind-4 dispatch stop")
        actual = [u.reg_read(reg) for reg in
                  (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)]
        require(actual == [CONTEXT, record["index"], record["size"], SOURCE + 16],
                "kind-4 indexed-writer arguments")
        rows.append({"name": record["name"], "index": record["index"],
                     "bytes": record["size"], "payload_offset": hex(record["payload_offset"])})
    return rows


def _partpara_rows(partpara, names):
    lba = unpack_from("<I", partpara)[0]
    rows = []
    for index in range(32):
        capacity, destination, initial_count, entry = unpack_from(
            "<4I", partpara, 4 + 16 * index)
        if index in LOADED:
            rows.append({"index": index, "kind4_name": names.get(index),
                         "capacity": capacity, "destination": hex(destination),
                         "entry": hex(entry), "initial_lba": hex(lba),
                         "initial_block_count": initial_count})
        lba = (lba + (capacity + 511) // 512) & 0xFFFFFFFF
    return rows


def _run_loader(boot, absent=(), stored_counts=False, fail_index=None, fail_times=0):
    from unicorn import (UC_ARCH_ARM, UC_HOOK_CODE, UC_HOOK_MEM_INVALID,
                         UC_HOOK_MEM_READ, UC_MODE_ARM, Uc)
    from unicorn.arm_const import (UC_ARM_REG_CPSR, UC_ARM_REG_LR, UC_ARM_REG_PC,
                                   UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2,
                                   UC_ARM_REG_R3, UC_ARM_REG_R12, UC_ARM_REG_SP,
                                   UC_CPU_ARM_CORTEX_A7)

    u = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    u.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_A7)
    for address, size in ((BOOT_BASE, 0x10000), (0x50B70000, 0x20000),
                          (0x50ADF000, 0x1000), (0x18004000, 0x1000),
                          (0x10000000, 0x10000), (0x4FE90000, 0x1000),
                          (0x4FFFF000, 0x1000), (0x1D022000, 0x1000)):
        u.mem_map(address, size)
    u.mem_write(BOOT_BASE, boot)

    def write32(address, value):
        u.mem_write(address, pack("<I", value & 0xFFFFFFFF))

    write32(MEDIA + 0x40, 0)
    write32(MEDIA + 0x44, 0x100)
    write32(MEDIA + 0x48, 0x200)
    lbas, descriptors = {}, {}
    for index in range(32):
        write32(TABLE + index * RECORD_STRIDE, 0)
        write32(TABLE + index * RECORD_STRIDE + 4, 0)
    for index in LOADED:
        record = TABLE + index * RECORD_STRIDE
        lba = 0x1000 + index * 0x100
        destination = 0x20000000 + index * 0x10000
        length = index * 512 + 1
        count = index + 20 if stored_counts else 0
        write32(record, 0 if index in absent else 1)
        write32(record + 4, 0)
        write32(record + 8, destination)
        write32(record + 12, 0x30000000 + index * 0x10000)
        write32(record + 16, lba)
        write32(record + 20, length)
        write32(record + 24, count)
        lbas[lba] = index
        descriptors[index] = {"lba": lba, "blocks": count or index + 1,
                              "destination": destination}

    registers = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)
    calls, table_reads, resource_reads, record_reads = [], [], [], []
    failure_count = 0
    fatal_loop = False
    expected_record_addresses = {
        0x50B00C70: TABLE + 1 * RECORD_STRIDE,
        0x50B00D14: TABLE + 3 * RECORD_STRIDE,
        0x50B00DB4: TABLE + 10 * RECORD_STRIDE,
        0x50B00E38: TABLE + 13 * RECORD_STRIDE,
        0x50B00EC8: TABLE + 5 * RECORD_STRIDE,
        0x50B00F5C: TABLE + 6 * RECORD_STRIDE,
    }

    def ret(value):
        u.reg_write(UC_ARM_REG_R0, value & 0xFFFFFFFF)
        # Make modeled AAPCS clobbering visible without touching saved registers.
        for reg, value2 in ((UC_ARM_REG_R1, 0xDEAD0001),
                            (UC_ARM_REG_R2, 0xDEAD0002),
                            (UC_ARM_REG_R3, 0xDEAD0003),
                            (UC_ARM_REG_R12, 0xDEAD000C)):
            u.reg_write(reg, value2)
        u.reg_write(UC_ARM_REG_PC, u.reg_read(UC_ARM_REG_LR))

    def code(uc, address, size, data):
        nonlocal failure_count, fatal_loop
        if address == STOP:
            uc.emu_stop()
            return
        if address == 0x50B01018:
            fatal_loop = True
            uc.emu_stop()
            return
        if address in (0x50B03CD4, 0x50B03E68, 0x50B03D90,
                       0x50B01538, 0x50B014B0):
            calls.append(hex(address))
            ret(0)
            return
        if address == 0x50B04400:
            destination, source, count = [u.reg_read(reg) for reg in registers[:3]]
            u.mem_write(destination, bytes(u.mem_read(source, count)))
            ret(destination)
            return
        if address == 0x50B03F04:
            start, count, destination = [u.reg_read(reg) for reg in registers[:3]]
            if start in (0x100, 0x200):
                table_reads.append(start)
                ret(0)
                return
            if start == 0 and count == 2 and destination == MEDIA:
                ret(0)
                return
            index = lbas.get(start)
            require(index is not None, "known modeled resource LBA")
            resource_reads.append(index)
            should_fail = index == fail_index and failure_count < fail_times
            if should_fail:
                failure_count += 1
            ret(1 if should_fail else 0)

    def read(uc, access, address, size, value, data):
        pc = u.reg_read(UC_ARM_REG_PC)
        if pc in expected_record_addresses:
            require(address == expected_record_addresses[pc] and size == 4,
                    "BOOT record-capacity read address")
            record_reads.append({"pc": hex(pc), "index":
                                 (address - TABLE) // RECORD_STRIDE,
                                 "address": hex(address)})

    u.hook_add(UC_HOOK_CODE, code)
    u.hook_add(UC_HOOK_MEM_READ, read, begin=TABLE,
               end=TABLE + 32 * RECORD_STRIDE - 1)

    invalid_access = []

    def invalid(uc, access, address, size, value, data):
        invalid_access.append((u.reg_read(UC_ARM_REG_PC), address, access))
        return False

    u.hook_add(UC_HOOK_MEM_INVALID, invalid)
    u.reg_write(UC_ARM_REG_CPSR, 0x10)
    u.reg_write(UC_ARM_REG_SP, STACK)
    u.reg_write(UC_ARM_REG_LR, STOP)
    try:
        u.emu_start(0x50B00A48, STOP, count=100000)
    except Exception:
        if invalid_access:
            pc, address, access = invalid_access[-1]
            raise ValueError(f"unmapped BOOT access {access} at {pc:#x} to {address:#x}")
        raise
    require(u.reg_read(UC_ARM_REG_PC) == (0x50B01018 if fatal_loop else STOP),
            "cold loader completion boundary")
    result = "fatal_loop" if fatal_loop else hex(u.reg_read(UC_ARM_REG_R0))
    return {"return": result, "table_lbas": [hex(x) for x in table_reads],
            "resource_indices": resource_reads, "record_capacity_reads": record_reads,
            "read_arguments": [
                {"index": index, "lba": hex(descriptors[index]["lba"]),
                 "blocks": descriptors[index]["blocks"],
                 "destination": hex(descriptors[index]["destination"])}
                for index in resource_reads
            ],
            "modeled_status_calls": calls}


def verify(decoded: bytes) -> dict:
    require(sha(decoded) == DECODED_SHA, "decoded image SHA-256")
    records, rtos, boot, partpara = _records(decoded)
    dispatch = _dispatch_kind4(rtos, records)
    names = {row["index"]: row["name"] for row in dispatch}
    require([row["index"] for row in dispatch] == [0, 1, 2, 5, 6, 3, 4],
            "kind-4 package record order")

    zero_count = _run_loader(boot)
    require(zero_count["return"] == "0x0" and
            zero_count["table_lbas"] == ["0x100"] and
            zero_count["resource_indices"] == list(LOADED), "cold load order")
    require([row["index"] for row in zero_count["record_capacity_reads"]] ==
            list(LOADED), "capacity read order")
    for row in zero_count["read_arguments"]:
        require(row["blocks"] == row["index"] + 1, "ceil byte length block count")

    stored_count = _run_loader(boot, stored_counts=True)
    require(stored_count["resource_indices"] == list(LOADED), "stored-count load order")
    for row in stored_count["read_arguments"]:
        require(row["blocks"] == row["index"] + 20, "stored block-count precedence")

    absent_cases = []
    for missing in LOADED:
        result = _run_loader(boot, absent=(missing,))
        require(result["return"] == "0x0" and
                result["resource_indices"] == [x for x in LOADED if x != missing],
                "zero-capacity resource skip")
        absent_cases.append({"absent_index": missing,
                             "resource_indices": result["resource_indices"]})

    fallback_cases = []
    for failed in LOADED:
        result = _run_loader(boot, fail_index=failed, fail_times=1)
        prefix = list(LOADED[:LOADED.index(failed) + 1])
        require(result["return"] == "0x0" and
                result["table_lbas"] == ["0x100", "0x200"] and
                result["resource_indices"] == prefix + list(LOADED),
                "single read failure table-copy fallback")
        fallback_cases.append({"failed_index": failed,
                               "resource_indices": result["resource_indices"]})

    double_failure = _run_loader(boot, fail_index=5, fail_times=2)
    prefix = list(LOADED[:LOADED.index(5) + 1])
    require(double_failure["return"] == "fatal_loop" and
            double_failure["table_lbas"] == ["0x100", "0x200"] and
            double_failure["resource_indices"] == prefix + prefix,
            "both table copies fail at resource")

    mapped = [index for index in LOADED if index in names]
    require(mapped == [1, 3, 5, 6] and names[5] == "LINUX", "identified BOOT resources")
    return {
        "decoded_sha256": DECODED_SHA,
        "rtos_sha256": RTOS_SHA,
        "boot_sha256": BOOT_SHA,
        "record_stride": hex(RECORD_STRIDE),
        "bank_stride": hex(BANK_STRIDE),
        "kind4_dispatch": dispatch,
        "partpara_loaded_rows": _partpara_rows(partpara, names),
        "cold_resource_sequence": [
            {"index": index, "kind4_name": names.get(index)} for index in LOADED],
        "zero_count_case": {k: zero_count[k] for k in
                            ("return", "table_lbas", "resource_indices",
                             "record_capacity_reads", "read_arguments")},
        "stored_count_case": {k: stored_count[k] for k in
                              ("return", "table_lbas", "resource_indices",
                               "read_arguments")},
        "zero_capacity_cases": absent_cases,
        "single_failure_fallback_cases": fallback_cases,
        "double_failure_index5": {k: double_failure[k] for k in
                                  ("return", "table_lbas", "resource_indices")},
        "identified_kind4_indices": mapped,
        "partition_only_without_kind4_header_indices": [10, 13],
        "scope": "Original RTOS kind-4 dispatch and complete original BOOT cold loader. "
                 "Synthetic partition/header RAM, successful initialization helpers and modeled "
                 "storage returns. Package headers and PARTPARA are parsed from the verified "
                 "decoded carrier. This proves software order, gates, retry and four kind-4 "
                 "identities; indices 10/13 have no kind-4 package header in this route and are "
                 "identified separately by check_boot_adjust_identity. It does not observe media, "
                 "reset, authentication, target execution or camera boot.",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("decoded", type=Path, help="private verified decoded image")
    parser.add_argument("--compare", type=Path, help="compare with an isolated JSON result")
    args = parser.parse_args()
    result = verify(args.decoded.read_bytes())
    if args.compare:
        require(result == json.loads(args.compare.read_text()), "saved result comparison")
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()

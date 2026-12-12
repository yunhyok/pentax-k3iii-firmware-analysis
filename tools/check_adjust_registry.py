"""Verify the K-3 III 2.20 adjustment-object registry and record layout.

The original RTOS initialized-data copy, lazy object constructors, registry
table stores, record-size methods, record-header writer and manager table
walker and parser are executed.  Guard acquisition, atexit registration, the
backing values read by object methods and tag-install services are modeled.
No adjustment payload, firmware write, device access or camera operation is
performed.
"""
import argparse
from collections import Counter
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
RTOS_BASE = 0x52500000
MANAGER = 0x10020000
OUTPUT = 0x18000000
OUTPUT_BYTES = 0x1800000
BACKING = 0x10035000
STACK = 0x1004E000
STOP = 0x1004F000
TABLE_RANGES = ((0x004, 0x24C), (0x24C, 0x3F8), (0x3F8, 0x40C))
CAPACITIES = (131072, 2031616, 18939904, 1179648)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def _rtos(decoded):
    require(sha(decoded) == DECODED_SHA, "decoded image SHA-256")
    records, _ = named_records(decoded)
    row = next(item for item in records if item["name"] == "RTOS")
    rtos = decoded[row["payload_offset"]:row["payload_offset"] + row["size"]]
    require(sha(rtos) == RTOS_SHA, "RTOS SHA-256")
    return rtos


def _machine(rtos, output=False):
    from unicorn import UC_ARCH_ARM, UC_MODE_ARM, Uc
    from unicorn.arm_const import UC_ARM_REG_CPSR, UC_CPU_ARM_CORTEX_A15

    u = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    u.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_A15)
    u.mem_map(RTOS_BASE, (len(rtos) + 0xFFF) & ~0xFFF)
    # Initialized data ends near 0x54565a80; adjustment singletons and their
    # guards are BSS objects around 0x5478xxxx.
    u.mem_map(0x54500000, 0x400000)
    u.mem_map(0x10000000, 0x60000)
    if output:
        u.mem_map(OUTPUT, OUTPUT_BYTES)
    u.mem_write(RTOS_BASE, rtos)
    u.reg_write(UC_ARM_REG_CPSR, 0x10)
    u.emu_start(0x5250038C, 0x525003A8, count=100000)
    return u


def _return(u, value=0):
    from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0

    u.reg_write(UC_ARM_REG_R0, value & 0xFFFFFFFF)
    u.reg_write(UC_ARM_REG_PC, u.reg_read(UC_ARM_REG_LR))


def _call(u, start, r0=0, r1=0, r2=0, r3=0, limit=20000):
    from unicorn.arm_const import (UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0,
                                   UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
                                   UC_ARM_REG_SP)

    u.reg_write(UC_ARM_REG_SP, STACK)
    u.reg_write(UC_ARM_REG_LR, STOP)
    u.reg_write(UC_ARM_REG_R0, r0)
    u.reg_write(UC_ARM_REG_R1, r1)
    u.reg_write(UC_ARM_REG_R2, r2)
    u.reg_write(UC_ARM_REG_R3, r3)
    u.emu_start(start & ~1, STOP, count=limit)
    require(u.reg_read(UC_ARM_REG_PC) == STOP, f"function {start:#x} return")
    return u.reg_read(UC_ARM_REG_R0)


def _tables(u):
    result = []
    for start, end in TABLE_RANGES:
        count = (end - start) // 4
        result.append(list(unpack(f"<{count}I", bytes(u.mem_read(MANAGER + start,
                                                                  end - start)))))
    return result


def _initialize(rtos):
    from unicorn import UC_HOOK_CODE
    from unicorn.arm_const import UC_ARM_REG_R0

    u = _machine(rtos, output=True)
    calls = Counter()
    service_events = []

    def hook(uc, address, size, data):
        if address == STOP:
            uc.emu_stop()
        elif address == 0x533AAEB4:  # lazy-static guard acquire
            calls["guard_acquire"] += 1
            guard = uc.reg_read(UC_ARM_REG_R0)
            value = unpack("<I", bytes(uc.mem_read(guard, 4)))[0]
            uc.mem_write(guard, pack("<I", value | 1))
            _return(uc, 1)
        elif address == 0x533AAF1C:  # guard release
            calls["guard_release"] += 1
            _return(uc)
        elif address == 0x526AAA50:  # atexit registration
            calls["atexit_registration"] += 1
            _return(uc)
        elif address == 0x526AB2A8:  # memset used by the record writer
            destination = uc.reg_read(UC_ARM_REG_R0)
            from unicorn.arm_const import UC_ARM_REG_R1, UC_ARM_REG_R2
            value = uc.reg_read(UC_ARM_REG_R1) & 0xFF
            count = uc.reg_read(UC_ARM_REG_R2)
            uc.mem_write(destination, bytes([value]) * count)
            _return(uc, destination)
        elif address == 0x526ACD04:  # memcpy used for the 16-byte tag
            from unicorn.arm_const import UC_ARM_REG_R1, UC_ARM_REG_R2
            destination = uc.reg_read(UC_ARM_REG_R0)
            source = uc.reg_read(UC_ARM_REG_R1)
            count = uc.reg_read(UC_ARM_REG_R2)
            uc.mem_write(destination, bytes(uc.mem_read(source, count)))
            _return(uc, destination)
        elif address == 0x526AC9C0:  # strlen used to validate a record tag
            pointer = uc.reg_read(UC_ARM_REG_R0)
            raw = bytes(uc.mem_read(pointer, 0x100))
            _return(uc, raw.find(b"\0") if b"\0" in raw else 0x100)
        elif address == 0x52FF69D0:  # service tag lookup/prepare
            from unicorn.arm_const import UC_ARM_REG_R1
            pointer = uc.reg_read(UC_ARM_REG_R1)
            tag = bytes(uc.mem_read(pointer, 16)).split(b"\0", 1)[0]
            service_events.append(("lookup", tag))
            _return(uc)
        elif address == 0x52FF8874:  # service record install
            from unicorn.arm_const import (UC_ARM_REG_R1, UC_ARM_REG_R2,
                                           UC_ARM_REG_R3)
            pointer = uc.reg_read(UC_ARM_REG_R1)
            tag = bytes(uc.mem_read(pointer, 16)).split(b"\0", 1)[0]
            service_events.append(("install", tag, uc.reg_read(UC_ARM_REG_R2),
                                   uc.reg_read(UC_ARM_REG_R3)))
            _return(uc, 1)
        elif address == 0x530FCED4:  # diagnostics
            calls["diagnostic"] += 1
            _return(uc)

    u.hook_add(UC_HOOK_CODE, hook)
    u.mem_write(MANAGER, bytes(0x600))
    require(_call(u, 0x52EAE4C4, MANAGER, limit=2000000) == 1,
            "registry initializer return")
    require(calls == {"guard_acquire": 203, "guard_release": 203,
                      "atexit_registration": 203}, "lazy singleton call counts")
    return u, calls, service_events


def _direct_store_tables(rtos):
    from unicorn.arm_const import UC_ARM_REG_R4, UC_ARM_REG_SP

    u = _machine(rtos)
    u.mem_write(MANAGER, bytes(0x600))
    u.reg_write(UC_ARM_REG_R4, MANAGER)
    u.reg_write(UC_ARM_REG_SP, STACK)
    # This range contains only address construction and stores into the three
    # manager tables.  It is deliberately replayed apart from all constructors.
    u.emu_start(0x52EAF4B4, 0x52EAFE38, count=20000)
    return _tables(u)


def _metadata(u, tables):
    objects = []
    u.mem_write(BACKING, bytes(0x1000))
    for table_index, table in enumerate(tables):
        for slot, address in enumerate(table):
            if not address:
                continue
            vtable, local_index, identifier, record_type = unpack(
                "<4I", bytes(u.mem_read(address, 16)))
            size_method = unpack("<I", bytes(u.mem_read(vtable + 0x2C, 4)))[0]
            payload_bytes = _call(u, size_method, address)
            objects.append({"table": table_index, "slot": slot, "address": address,
                            "vtable": vtable, "local_index": local_index,
                            "identifier": identifier, "record_type": record_type,
                            "payload_bytes": payload_bytes})
    require(len(objects) == 203 and len({row["address"] for row in objects}) == 203,
            "203 unique registered objects")
    require({row["local_index"] for row in objects} == {0, 1, 2, 3},
            "four adjustment work groups")
    require(len({(row["local_index"], row["identifier"], row["record_type"])
                 for row in objects}) == len(objects), "full record identifiers are unique")
    return objects


def _record_headers(u, objects, tables):
    # First run the original single-record writer for every object.  A distinct
    # synthetic first word lets us verify the vtable +0x10 field without using
    # or publishing actual adjustment values.
    tags = set()
    for number, row in enumerate(objects):
        marker = 0xA5000000 | number
        u.mem_write(BACKING, pack("<I", marker) + bytes(0xFFC))
        u.mem_write(row["address"] + 0x1C, pack("<I", BACKING))
        u.mem_write(OUTPUT, bytes(0x20))
        length = _call(u, 0x52EAAFC0, OUTPUT, row["address"])
        header = bytes(u.mem_read(OUTPUT, 0x20))
        record_type, identifier, size = unpack_from("<HHI", header)
        status, reserved = unpack_from("<II", header, 0x18)
        require((record_type, identifier, size) ==
                (row["record_type"] & 0xFFFF, row["identifier"] & 0xFFFF,
                 row["payload_bytes"]), "record header identifiers and size")
        require((status, reserved, length) ==
                (marker, 0, row["payload_bytes"] + 0x20),
                "record header status, reserved word and returned length")
        tag = header[8:24]
        require(any(tag), "non-empty record tag")
        tags.add(tag)
    require(len(tags) == len(objects), "unique record tags")

    # Then run the original manager walker once per local work area.  It filters
    # the same three tables, writes a header, advances by payload size + 0x20,
    # and therefore proves the complete record boundary sequence.  Payload gaps
    # remain synthetic zero bytes.
    cursor = OUTPUT
    walker_records = 0
    for local_index in range(4):
        selected = []
        by_address = {row["address"]: row for row in objects}
        for table in tables:
            for address in table:
                if address and by_address[address]["local_index"] == local_index:
                    selected.append(by_address[address])
        u.mem_write(BACKING, pack("<I", 0x13579BDF) + bytes(0xFFC))
        u.mem_write(MANAGER + 0x42C + local_index * 0x20, pack("<I", cursor))
        _call(u, 0x52EAC6FC, MANAGER, local_index, limit=200000)
        position = cursor
        for row in selected:
            header = bytes(u.mem_read(position, 0x20))
            record_type, identifier, size = unpack_from("<HHI", header)
            status, reserved = unpack_from("<II", header, 0x18)
            require((record_type, identifier, size, status, reserved) ==
                    (row["record_type"] & 0xFFFF, row["identifier"] & 0xFFFF,
                     row["payload_bytes"], 0x13579BDF, 0),
                    "manager walker record boundary and header")
            position += size + 0x20
        cursor = position
        walker_records += len(selected)
    require(walker_records == len(objects), "manager walker covered every object")
    require(cursor - OUTPUT == sum(row["payload_bytes"] + 0x20 for row in objects),
            "manager walker total record bytes")
    return len(tags), walker_records


def _parser_routes(u, objects, service_events):
    magic = 0xA55A5AA5
    service = BACKING + 0x800
    u.mem_write(MANAGER + 0x4A4, pack("<I", service))
    special = [row for row in objects if 0x82 <= row["identifier"] <= 0x91]
    require([(row["table"], row["slot"], row["identifier"], row["local_index"],
              row["record_type"], row["payload_bytes"]) for row in special] ==
            [(0, number, number, 3, 0x23, 16) for number in range(0x82, 0x92)],
            "special record window is table-0 slots/IDs 0x82 through 0x91")

    cases = []
    fixtures = (
        ("flag_zero", 0, 0x10203040, 0x50607080, 187),
        ("status_magic", 1, magic, 0x50607080, 187),
        ("payload_magic", 1, 0x10203040, magic, 187),
        ("neither_magic", 1, 0x10203040, 0x50607080, 0),
    )
    for label, flag, status_word, payload_word, expected_installs in fixtures:
        cursor = OUTPUT + 0x10
        expected = []
        for row in objects:
            u.mem_write(BACKING, pack("<I", status_word) + bytes(0xFFC))
            u.mem_write(row["address"] + 0x1C, pack("<I", BACKING))
            length = _call(u, 0x52EAAFC0, cursor, row["address"])
            tag = bytes(u.mem_read(cursor + 8, 16)).split(b"\0", 1)[0]
            payload = cursor + 0x20
            u.mem_write(payload, pack("<I", payload_word))
            if not 0x82 <= row["identifier"] <= 0x91:
                expected.append((tag, payload, row["payload_bytes"]))
            cursor += length
        service_events.clear()
        result = _call(u, 0x52EAC8C8, MANAGER, OUTPUT, cursor - OUTPUT, flag,
                       limit=200000)
        lookups = [event[1] for event in service_events if event[0] == "lookup"]
        installs = [event[1:] for event in service_events if event[0] == "install"]
        if expected_installs:
            require(installs == expected and lookups == [row[0] for row in expected],
                    f"parser route for {label}")
        else:
            require(not installs and not lookups, f"parser rejection for {label}")
        require(result == 1 and len(installs) == expected_installs,
                f"parser return/count for {label}")
        cases.append({"case": label, "flag": flag,
                      "status_magic": status_word == magic,
                      "payload_first_word_magic": payload_word == magic,
                      "installed_records": len(installs)})
    return {
        "entry": "0x52eac8c8",
        "special_identifier_range": ["0x82", "0x91"],
        "special_records_skipped_before_gate": len(special),
        "special_records": {"table": 0, "slots_equal_identifiers": True,
                            "local_index": 3, "record_type": "0x23",
                            "payload_bytes_each": 16},
        "ordinary_records": len(objects) - len(special),
        "cases": cases,
        "ordinary_route": "tag lookup, then payload install",
    }


def verify(decoded):
    rtos = _rtos(decoded)
    u, calls, service_events = _initialize(rtos)
    tables = _tables(u)
    direct = _direct_store_tables(rtos)
    require(tables == direct, "isolated direct stores match full lazy initialization")
    table_rows = []
    for index, table in enumerate(tables):
        populated = sum(bool(address) for address in table)
        table_rows.append({"table": index, "slots": len(table),
                           "populated": populated, "empty": len(table) - populated})
    require([(row["slots"], row["populated"], row["empty"])
             for row in table_rows] == [(146, 95, 51), (107, 103, 4), (5, 5, 0)],
            "three registry table populations")

    objects = _metadata(u, tables)
    unique_tags, walker_records = _record_headers(u, objects, tables)
    parser = _parser_routes(u, objects, service_events)
    local_rows = []
    for local_index, capacity in enumerate(CAPACITIES):
        selected = [row for row in objects if row["local_index"] == local_index]
        histogram = Counter(row["payload_bytes"] for row in selected)
        payload = sum(row["payload_bytes"] for row in selected)
        record_bytes = payload + len(selected) * 0x20
        require(record_bytes <= capacity, "record bytes fit work-area capacity")
        local_rows.append({
            "local_index": local_index,
            "objects": len(selected),
            "payload_bytes": payload,
            "record_header_bytes": len(selected) * 0x20,
            "record_bytes": record_bytes,
            "capacity_bytes": capacity,
            "capacity_remaining_after_records": capacity - record_bytes,
            "payload_size_histogram": {str(size): histogram[size]
                                       for size in sorted(histogram)},
        })
    require([row["objects"] for row in local_rows] == [168, 2, 8, 25],
            "objects per local work area")
    require([row["record_bytes"] for row in local_rows] ==
            [123424, 1966144, 18881544, 1133544], "record bytes per work area")

    return {
        "decoded_sha256": DECODED_SHA,
        "rtos_sha256": RTOS_SHA,
        "initializer": {
            "entry": "0x52eae4c4",
            "isolated_table_store_range": ["0x52eaf4b4", "0x52eafe38"],
            "lazy_singletons": calls["guard_acquire"],
            "isolated_stores_match_full_initialization": True,
        },
        "tables": table_rows,
        "registered_objects": len(objects),
        "empty_slots": sum(row["empty"] for row in table_rows),
        "local_work_areas": local_rows,
        "record_header": {
            "bytes": 0x20,
            "fields": {"record_type": "u16@+0", "identifier": "u16@+2",
                       "payload_bytes": "u32@+4", "tag": "16 bytes@+8",
                       "status": "u32@+0x18", "reserved_zero": "u32@+0x1c"},
            "headers_replayed": len(objects),
            "unique_nonempty_tags": unique_tags,
            "manager_walker_records": walker_records,
            "manager_walker_boundary_match": True,
        },
        "record_parser": parser,
        "scope": "Original RTOS initialized-data copy, lazy adjustment-object constructors, "
                 "three registry-table stores, per-object size methods, 32-byte record-header "
                 "writer, manager table walker and record parser. Guard/atexit services, "
                 "synthetic object backing values and tag-install services are modeled. "
                 "Counts, payload-size returns, record headers, table order, boundaries and "
                 "parser gates are verified; actual adjustment values and effects, the special "
                 "records' later consumer, media contents, persistence, reset and camera "
                 "behavior are not observed.",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("decoded", type=Path, help="local decoded.bin (not distributed)")
    parser.add_argument("--compare", type=Path, help="compare with a published JSON object")
    args = parser.parse_args()
    result = verify(args.decoded.read_bytes())
    if args.compare:
        if result != json.loads(args.compare.read_text(encoding="utf-8")):
            raise SystemExit("Adjustment registry evidence differs")
        print("K-3 III 2.20 adjustment registry evidence matched")
    else:
        print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()

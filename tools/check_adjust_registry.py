"""Verify the K-3 III 2.20 adjustment-object registry and record layout.

The original RTOS initialized-data copy, lazy object constructors, registry
table stores, record-size methods, record-header writer, manager table walker,
parser and per-object load dispatcher are executed.  Guard acquisition, atexit
registration, the backing values read by object methods and storage services
are modeled.  No adjustment payload, firmware write, device access or camera
operation is performed.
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
        elif address == 0x52FF83D0:  # backup-key lookup/prepare
            from unicorn.arm_const import UC_ARM_REG_R1
            service_events.append(("backup_probe", uc.reg_read(UC_ARM_REG_R1)))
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


def _special_record_consumers(u, objects, service_events):
    """Replay the backup collector's local-3 dispatch and special leaf loader."""
    from unicorn import UC_HOOK_CODE
    from unicorn.arm_const import (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2,
                                   UC_ARM_REG_R3)

    local3 = [row for row in objects if row["local_index"] == 3]
    special = [row for row in local3 if 0x82 <= row["identifier"] <= 0x91]
    by_address = {row["address"]: row for row in local3}
    load_methods = {
        row["address"]: unpack(
            "<I", bytes(u.mem_read(row["vtable"] + 0x38, 4)))[0]
        for row in local3
    }
    require(len(local3) == 25 and len(special) == 16,
            "local-3 and special object counts")
    require({load_methods[row["address"]] for row in special} == {0x52EB776C},
            "special objects share their load method")
    require(sum(method == 0x52EB776C for method in load_methods.values()) == 16,
            "special load method is exclusive to the 16-record window")
    callsite = 0x52EACF4C
    instruction = unpack("<I", bytes(u.mem_read(callsite, 4)))[0]
    displacement = instruction & 0xFFFFFF
    if displacement & 0x800000:
        displacement -= 0x1000000
    require((instruction >> 24) & 0xF == 0xB and
            (callsite + 8 + displacement * 4) & 0xFFFFFFFF == 0x52EABDC4,
            "backup collector direct call to per-object dispatcher")

    # Replay the original dispatcher.  Its virtual leaves are intercepted so
    # this pass cannot touch a resource or device service.
    dispatch = []
    method_entries = set(load_methods.values())

    def dispatch_hook(uc, address, size, data):
        if address not in method_entries:
            return
        object_address = uc.reg_read(UC_ARM_REG_R0)
        row = by_address.get(object_address)
        require(row is not None and load_methods[object_address] == address,
                "dispatcher object/method pair")
        dispatch.append(row["identifier"])
        _return(uc, 1)

    hook = u.hook_add(UC_HOOK_CODE, dispatch_hook,
                      begin=min(method_entries), end=max(method_entries))
    require(_call(u, 0x52EABDC4, MANAGER, 3, limit=200000) == 1,
            "successful-load per-object dispatcher return")
    u.hook_del(hook)
    require(dispatch == [row["identifier"] for row in local3],
            "successful-load dispatcher table order")

    # Execute the shared special leaf with modeled size/copy services.  Keys
    # and destinations remain private; only their counts and route are emitted.
    holder = BACKING + 0x800
    service = BACKING + 0x900
    u.mem_write(holder + 4, pack("<I", service))
    for number, row in enumerate(special):
        u.mem_write(row["address"] + 0x1C,
                    pack("<I", BACKING + 0xA00 + number * 0x20))
    current_size = [16]
    leaf_events = []

    def leaf_hook(uc, address, size, data):
        if address == 0x52FEE52C:  # adjustment service singleton
            _return(uc, holder)
        elif address == 0x52FF7D10:  # available bytes for key
            leaf_events.append(("size", uc.reg_read(UC_ARM_REG_R1),
                                uc.reg_read(UC_ARM_REG_R2)))
            _return(uc, current_size[0])
        elif address == 0x52FF6FA4:  # keyed copy into object backing
            leaf_events.append(("copy", uc.reg_read(UC_ARM_REG_R1),
                                uc.reg_read(UC_ARM_REG_R2),
                                uc.reg_read(UC_ARM_REG_R3)))
            _return(uc, 1)

    hook = u.hook_add(UC_HOOK_CODE, leaf_hook)
    first = special[0]
    boundary_cases = []
    for available in (0, 16, 32):
        current_size[0] = available
        leaf_events.clear()
        result = _call(u, 0x52EB776C, first["address"], limit=2000)
        copies = [event for event in leaf_events if event[0] == "copy"]
        require(len([event for event in leaf_events if event[0] == "size"]) == 1,
                "special leaf size query")
        expected_copy = [] if available == 0 else [min(available, 16)]
        require([event[3] for event in copies] == expected_copy,
                "special leaf 16-byte cap")
        require(bool(result) == bool(available), "special leaf boundary result")
        boundary_cases.append({"available_bytes": available,
                               "copy_bytes": expected_copy[0] if expected_copy else 0,
                               "return": bool(result)})

    current_size[0] = 16
    keys = set()
    destinations = set()
    for row in special:
        leaf_events.clear()
        require(_call(u, 0x52EB776C, row["address"], limit=2000) == 1,
                "special leaf return")
        require(len(leaf_events) == 2, "special leaf service count")
        size_event, copy_event = leaf_events
        require(size_event[0] == "size" and copy_event[0] == "copy",
                "special leaf service order")
        key = size_event[1]
        primary_key, backup_key, destination = unpack(
            "<3I", bytes(u.mem_read(row["address"] + 0x14, 12)))
        require(key == primary_key == copy_event[1] and key != 0,
                "special leaf primary key")
        require(backup_key == 0, "special leaf has no backup key")
        require(destination == copy_event[2] and destination != 0,
                "special leaf backing destination")
        keys.add(key)
        destinations.add(destination)
    u.hook_del(hook)
    require(len(keys) == 16 and len(destinations) == 16,
            "special keys and backing destinations are unique")

    service_events.clear()
    return {
        "backup_collector_callsite": "0x52eacf4c",
        "collection_dispatcher": "0x52eabdc4",
        "local_index": 3,
        "objects_dispatched": len(dispatch),
        "special_objects_dispatched": sum(0x82 <= value <= 0x91
                                            for value in dispatch),
        "vtable_slot": "+0x38",
        "special_load_method": "0x52eb776c",
        "unique_primary_keys": len(keys),
        "zero_backup_keys": sum(
            unpack("<I", bytes(u.mem_read(row["address"] + 0x18, 4)))[0] == 0
            for row in special),
        "modeled_nonzero_backing_destinations": len(destinations),
        "boundary_cases": boundary_cases,
        "route": "primary-key size query, then min(reported bytes, 16) copy",
    }


def _special_reference_census(u, rtos, objects):
    """Count static references without publishing object addresses or keys.

    This deliberately uses a small independent ARM decoder rather than the
    Unicorn execution above.  MOVW/MOVT pairs are accepted only when they use
    the same register and are at most 0x80 bytes apart.  Scanning aligned words
    over the complete RTOS is conservative: instruction-shaped data would be
    counted too, not silently discarded.
    """
    special = [row for row in objects if 0x82 <= row["identifier"] <= 0x91]
    addresses = {row["address"] for row in special}
    primary_keys = {
        unpack("<I", bytes(u.mem_read(row["address"] + 0x14, 4)))[0]
        for row in special
    }
    require(len(primary_keys) == 16 and all(primary_keys),
            "16 unique nonzero special primary keys")
    leaf = 0x52EB776C
    dispatcher = 0x52EABDC4
    last_movw = {}
    constructions = []
    key_constructions = []
    direct_branches = []
    object_pointer_words = []
    leaf_pointer_words = []

    for offset in range(0, len(rtos) - 3, 4):
        word = unpack_from("<I", rtos, offset)[0]
        address = RTOS_BASE + offset
        opcode = word & 0x0FF00000
        register = (word >> 12) & 0xF
        immediate = ((word >> 4) & 0xF000) | (word & 0xFFF)
        if opcode == 0x03000000:  # MOVW
            last_movw[register] = (address, immediate)
        elif opcode == 0x03400000 and register in last_movw:  # MOVT
            low_address, low = last_movw[register]
            value = (immediate << 16) | low
            if address - low_address <= 0x80 and value in addresses:
                constructions.append((low_address, address, value))
            if address - low_address <= 0x80 and value in primary_keys:
                key_constructions.append((low_address, address, value))

        # ARM B/BL immediate.  BL is the only direct transfer found here, but
        # retain B as well so a future tail call cannot evade this census.
        branch_opcode = (word >> 24) & 0xF
        condition = word >> 28
        if branch_opcode in (0xA, 0xB) and condition != 0xF:
            displacement = word & 0xFFFFFF
            if displacement & 0x800000:
                displacement -= 1 << 24
            target = (address + 8 + displacement * 4) & 0xFFFFFFFF
            if target in (dispatcher, leaf):
                direct_branches.append((address, target))

        if word in addresses:
            object_pointer_words.append(address)
        if word == leaf:
            leaf_pointer_words.append(address)

    require(len(constructions) == 32, "two static constructions per special object")
    per_object = Counter(value for _, _, value in constructions)
    require(set(per_object.values()) == {2} and len(per_object) == 16,
            "special object construction multiplicity")
    require(not object_pointer_words, "no aligned special-object pointer words")
    require(direct_branches == [(0x52EACF4C, dispatcher)],
            "single direct branch reaches the special collection dispatcher")
    require(len(leaf_pointer_words) == 16,
            "shared special leaf occurs once in each special vtable")

    key_pointer_counts = Counter(
        word for offset in range(0, len(rtos) - 3, 4)
        if (word := unpack_from("<I", rtos, offset)[0]) in primary_keys
    )
    require(not key_constructions and len(key_pointer_counts) == 16 and
            set(key_pointer_counts.values()) == {1},
            "each special primary-key pointer occurs once and is never constructed")
    key_literal_occurrences = []
    key_lengths = []
    for pointer in primary_keys:
        offset = pointer - RTOS_BASE
        require(0 <= offset < len(rtos), "special primary key points inside RTOS")
        end = rtos.find(b"\0", offset, offset + 0x40)
        require(end != -1, "special primary key is NUL terminated")
        literal = rtos[offset:end + 1]
        key_lengths.append(len(literal) - 1)
        key_literal_occurrences.append(rtos.count(literal))
    require(set(key_lengths) == {15} and set(key_literal_occurrences) == {1},
            "each private key literal is 15 bytes and occurs once")

    store = [(start, end) for start, end, _ in constructions
             if 0x52EAF000 <= start < 0x52EB0000]
    constructors = [(start, end) for start, end, _ in constructions
                    if 0x52EB0000 <= start < 0x52EB2000]
    require(len(store) == len(constructors) == 16,
            "special references split between table stores and constructors")
    return {
        "scan": "all 4-byte-aligned RTOS words",
        "special_objects": 16,
        "object_address_constructions": len(constructions),
        "constructions_per_object": 2,
        "construction_regions": [
            {"role": "registry table stores", "count": len(store),
             "first": hex(min(start for start, _ in store)),
             "last": hex(max(end for _, end in store))},
            {"role": "lazy constructor tail", "count": len(constructors),
             "first": hex(min(start for start, _ in constructors)),
             "last": hex(max(end for _, end in constructors))},
        ],
        "aligned_object_pointer_words": len(object_pointer_words),
        "primary_key_pointer_words": sum(key_pointer_counts.values()),
        "primary_key_pointer_words_per_key": 1,
        "primary_key_immediate_constructions": len(key_constructions),
        "primary_key_literal_bytes_each": 15,
        "nul_terminated_key_literal_occurrences_per_key": 1,
        "direct_dispatcher_branches": [hex(site) for site, target in direct_branches
                                       if target == dispatcher],
        "direct_leaf_branches": [hex(site) for site, target in direct_branches
                                 if target == leaf],
        "leaf_pointer_words": len(leaf_pointer_words),
        "leaf_pointer_role": "one +0x38 vtable entry per special object",
        "interpretation": "No direct singleton or primary-key consumer was found "
                          "outside registry metadata and construction. The shared leaf "
                          "remains reachable through virtual dispatch; enumeration or "
                          "derived-key consumers are not excluded by this census.",
    }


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


def _salvage_route(u, objects, service_events):
    """Prove which local-3 records invalid-payload salvage can preserve."""
    local3 = [row for row in objects if row["local_index"] == 3]
    expected = []
    for row in local3:
        key = unpack("<I", bytes(u.mem_read(row["address"] + 0x18, 4)))[0]
        if key:
            expected.append((row, key))
    require([row["identifier"] for row, _ in expected] == [0x14, 0x65, 0x69],
            "three local-3 backup-key objects")

    cursor = OUTPUT
    u.mem_write(BACKING, pack("<I", 0xA55A5AA5) + bytes(0xFFC))
    for row in local3:
        u.mem_write(row["address"] + 0x1C, pack("<I", BACKING))
    u.mem_write(MANAGER + 0x42C + 3 * 0x20, pack("<I", cursor))
    _call(u, 0x52EAC6FC, MANAGER, 3, limit=200000)
    length = sum(row["payload_bytes"] + 0x20 for row in local3)
    u.mem_write(MANAGER + 0x428 + 3 * 0x20, pack("<I", length))
    u.mem_write(MANAGER + 0x4A4, pack("<I", BACKING + 0x800))
    service_events.clear()
    _call(u, 0x52EACCDC, MANAGER, 3, limit=200000)
    probes = [event for event in service_events if event[0] == "backup_probe"]
    installs = [event for event in service_events if event[0] == "install"]
    require([event[1] for event in probes] == [key for _, key in expected],
            "salvage probes only backup-key objects")
    require(len(installs) == 3, "salvage installs three backup-key records")
    require(not any(0x82 <= row["identifier"] <= 0x91 for row, _ in expected),
            "special window is not the backup salvage route")
    service_events.clear()
    return {
        "entry": "0x52eaccdc",
        "local_index": 3,
        "records_scanned": len(local3),
        "backup_key_objects": len(expected),
        "backup_key_identifiers": [hex(row["identifier"]) for row, _ in expected],
        "records_installed": len(installs),
        "special_records_installed": 0,
        "header_status_required": "0xa55a5aa5",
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
    special_consumers = _special_record_consumers(u, objects, service_events)
    special_references = _special_reference_census(u, rtos, objects)
    unique_tags, walker_records = _record_headers(u, objects, tables)
    parser = _parser_routes(u, objects, service_events)
    salvage = _salvage_route(u, objects, service_events)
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
        "special_record_consumers": special_consumers,
        "special_reference_census": special_references,
        "invalid_payload_salvage": salvage,
        "scope": "Original RTOS initialized-data copy, lazy adjustment-object constructors, "
                 "three registry-table stores, per-object size methods, 32-byte record-header "
                 "writer, manager table walker, parser, backup-collection dispatcher, special "
                 "16-byte leaf loader and invalid-payload salvage are executed. A separate "
                 "aligned-word decoder censuses direct object, dispatcher and leaf references. "
                 "Guard/atexit, "
                 "keyed size/copy and install services are modeled. Counts, payload-size "
                 "returns, record boundaries and the special records' separate consumer are "
                 "verified; actual adjustment values and effects, media contents, persistence, "
                 "reset and camera behavior are not observed.",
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

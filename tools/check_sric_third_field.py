"""Audit the third word of the K-3 III 2.20 SRIC filter response.

The replay uses only synthetic RAM and peripheral mappings.  It distinguishes
the two generated filter means from the third active word, without assigning
physical sensor names or units to any of them.
"""
from hashlib import sha256
from struct import pack, unpack, unpack_from

from check_peripheral_records import DECODED, RAM, SRIC, require
from check_sric_gyro_path import initialized
from check_sric_link import ACTIVE, STATUS

STAGED = RAM + 0x393C
LATCH = RAM + 0xF12
OUTPUT = RAM + 0xA000
POINTER_SLOTS = (0xBF8, 0xBFC, 0xC60, 0xC64, 0xC7C, 0xC80,
                 0xC94, 0xC98, 0xB64, 0xB68, 0xC68)


def _thumb_mov_pairs(image):
    """Return short-range Thumb-2 MOVW/MOVT constructions.

    The decoder is intentionally small and independent of Capstone.  It is
    conservative because it scans every halfword, including instruction-like
    data, rather than relying on a recovered function map.
    """
    candidates = []
    for offset in range(0, len(image) - 3, 2):
        first, second = unpack_from("<HH", image, offset)
        if first & 0xFBF0 == 0xF240:
            kind = "movw"
        elif first & 0xFBF0 == 0xF2C0:
            kind = "movt"
        else:
            continue
        if second & 0x8000:
            continue
        register = (second >> 8) & 0xF
        immediate = ((first & 0xF) << 12) | (((first >> 10) & 1) << 11)
        immediate |= ((second >> 12) & 7) << 8 | (second & 0xFF)
        candidates.append((offset, kind, register, immediate))

    pairs = []
    for index, (offset, kind, register, low) in enumerate(candidates):
        if kind != "movw":
            continue
        for high_offset, high_kind, high_register, high in candidates[index + 1:]:
            if high_offset - offset > 16:
                break
            if high_register != register:
                continue
            if high_kind == "movt":
                pairs.append((offset, high_offset, (high << 16) | low))
            break
    return pairs


def probe_direct_reference_census(image):
    """Classify and execute every direct literal load of the active record."""
    from collections import Counter
    from unicorn import (UC_HOOK_CODE, UC_HOOK_MEM_INVALID, UC_HOOK_MEM_READ,
                         UC_HOOK_MEM_WRITE, UC_MEM_READ)

    targets = (ACTIVE, ACTIVE + 4, ACTIVE + 8)
    literal_offsets = []
    for target in targets:
        needle = pack("<I", target)
        start = 0
        hits = []
        while True:
            offset = image.find(needle, start)
            if offset < 0:
                break
            hits.append(offset)
            start = offset + 1
        literal_offsets.append(hits)
    require([len(row) for row in literal_offsets] == [4, 0, 0],
            "active direct literal words")

    pool_offsets = {offset for row in literal_offsets for offset in row}
    xrefs = []
    for offset in range(0, len(image) - 1, 2):
        halfword = unpack_from("<H", image, offset)[0]
        if halfword & 0xF800 != 0x4800:  # 16-bit LDR Rt, [PC, #imm]
            continue
        pool = ((offset + 4) & ~3) + ((halfword & 0xFF) << 2)
        if pool in pool_offsets:
            xrefs.append((offset, pool))
    per_pool = Counter(pool for _, pool in xrefs)
    require([per_pool[offset] for offset in literal_offsets[0]] == [12, 11, 4, 2],
            "active literal xref multiplicities")

    constructed = [row for row in _thumb_mov_pairs(image) if row[2] in targets]
    require(not constructed, "no direct active MOVW/MOVT construction")

    startup = initialized(image)
    startup_ram = bytes(startup.u.mem_read(RAM, 0x10000))
    startup_pointer_hits = sum(
        startup_ram.count(pack("<I", target)) for target in targets)
    require(startup_pointer_hits == 0, "no active pointers in initialized RAM")

    xref_addresses = {offset for offset, _ in xrefs}
    executed = set()
    active_events = []

    def watched():
        machine = initialized(image)
        core, reg = machine.u, machine.reg

        def capture_code(uc, pc, size, user):
            if pc in xref_addresses:
                executed.add(pc)

        def capture_access(uc, kind, address, size, value, user):
            active_events.append(("read" if kind == UC_MEM_READ else "write",
                                  uc.reg_read(reg.UC_ARM_REG_PC),
                                  address - ACTIVE, size))

        core.hook_add(UC_HOOK_CODE, capture_code)
        core.hook_add(UC_HOOK_MEM_READ, capture_access,
                      begin=ACTIVE, end=ACTIVE + 11)
        core.hook_add(UC_HOOK_MEM_WRITE, capture_access,
                      begin=ACTIVE, end=ACTIVE + 11)
        return machine

    machine = watched()
    machine.u.mem_write(ACTIVE, pack("<3i", 17, 19, 23))
    require(machine.dispatch((0x42, bytes(16))) == pack(">3iB3x", 17, 19, 23, 0),
            "direct census response")

    machine = watched()
    machine.u.mem_write(RAM + 0x3948, pack("<4i", 31, 33, 35, 37))
    machine.u.mem_write(RAM + 0x3958, pack("<4i", -43, -41, -39, -37))
    machine.run(0x12B62)

    machine = watched()
    machine.u.mem_write(ACTIVE, pack("<3i", 17, 19, 23))
    machine.run(0x15DDC, OUTPUT)

    apply_cases = (((17, 19, 23), (7, -9, 99)),
                   ((2**31 - 1, -2**31, 23), (1, 1, 0)),
                   ((-2**31, 2**31 - 1, 23), (1, 1, 0)))
    for initial, pending in apply_cases:
        machine = watched()
        configure_outputs(machine)
        machine.u.mem_write(ACTIVE, pack("<3i", *initial))
        machine.u.mem_write(STATUS, b"\0")
        machine.u.mem_write(LATCH, b"\0")
        require(machine.dispatch((0x1E, pack(">3i4x", *pending))) == bytes(16),
                "direct census staged acknowledgement")
        machine.run(0x12986)

    # This projection function is outside the apply call chain above but owns
    # the remaining two direct literal loads.  Its peripheral destinations are
    # mapped as empty synthetic pages on first access.
    machine = watched()
    core, reg = machine.u, machine.reg
    machine.u.mem_write(ACTIVE, pack("<3i", 17, 19, 23))
    mapped_pages = set()

    def map_synthetic_page(uc, access, address, size, value, user):
        page = address & ~0xFFF
        if page in mapped_pages:
            return False
        try:
            uc.mem_map(page, 0x1000)
        except Exception:
            return False
        mapped_pages.add(page)
        return True

    core.hook_add(UC_HOOK_MEM_INVALID, map_synthetic_page)
    core.reg_write(reg.UC_ARM_REG_SP, RAM + 0xF000)
    core.reg_write(reg.UC_ARM_REG_LR, 0x1001)
    core.reg_write(reg.UC_ARM_REG_R0, 1)
    core.reg_write(reg.UC_ARM_REG_R1, 1)
    core.emu_start(0x12D49, 0x1000, count=5000)
    require(core.reg_read(reg.UC_ARM_REG_PC) == 0x1000,
            "direct census projection return")

    require(executed == xref_addresses, "all active literal xrefs executed")
    reads = [row for row in active_events if row[0] == "read"]
    writes = [row for row in active_events if row[0] == "write"]
    require({row[2] for row in reads} == {0, 4, 8}, "direct census read offsets")
    require({row[2] for row in writes} == {0, 4}, "direct census write offsets")
    require(len(reads) == 46 and len(writes) == 8, "direct census access counts")
    return {
        "literal_words_by_target_offset": [len(row) for row in literal_offsets],
        "literal_load_xrefs": len(xrefs),
        "xrefs_by_literal_word": [per_pool[offset] for offset in literal_offsets[0]],
        "executed_xrefs": len(executed),
        "executed_paths": 7,
        "active_read_events": len(reads),
        "active_write_events": len(writes),
        "read_offsets": [0, 4, 8],
        "write_offsets": [0, 4],
        "third_word_write_events": 0,
        "thumb_movw_movt_target_constructions": len(constructed),
        "initialized_ram_target_pointer_words": startup_pointer_hits,
    }


def probe_bounded_command_continuations(image):
    """Complete the three command handlers that exceeded the short budget."""
    from unicorn import (UC_HOOK_CODE, UC_HOOK_MEM_INVALID, UC_HOOK_MEM_WRITE,
                         UC_PROT_ALL)

    def execute(tag, payload, instruction_budget, on_code=None):
        machine = initialized(image)
        core, reg = machine.u, machine.reg
        core.mem_protect(0, len(image), UC_PROT_ALL)
        core.mem_map(RAM + 0x10000, 0x20000)
        mapped_pages = set()
        active_writes = []
        instructions = [0]

        def map_synthetic_page(uc, access, address, size, value, user):
            page = address & ~0xFFF
            if page in mapped_pages:
                return False
            try:
                uc.mem_map(page, 0x1000)
            except Exception:
                return False
            mapped_pages.add(page)
            return True

        def capture_code(uc, pc, size, user):
            instructions[0] += 1
            if on_code is not None:
                on_code(uc, reg, pc)

        def capture_write(uc, access, address, size, value, user):
            active_writes.append((address - ACTIVE, size))

        core.hook_add(UC_HOOK_MEM_INVALID, map_synthetic_page)
        core.hook_add(UC_HOOK_CODE, capture_code)
        core.hook_add(UC_HOOK_MEM_WRITE, capture_write,
                      begin=ACTIVE, end=ACTIVE + 11)
        core.mem_write(RAM + 0x8000, bytes([tag, 0, len(payload)]) + payload)
        core.reg_write(reg.UC_ARM_REG_SP, RAM + 0x2F000)
        core.reg_write(reg.UC_ARM_REG_LR, 0x1001)
        core.reg_write(reg.UC_ARM_REG_R0, RAM + 0x8000)
        core.emu_start(0xBB21, 0x1000, count=instruction_budget)
        require(core.reg_read(reg.UC_ARM_REG_PC) == 0x1000,
                "bounded command continuation return")
        require(core.reg_read(reg.UC_ARM_REG_R0) == 0,
                "bounded command dispatcher return")
        require(len(machine.responses) == 1, "bounded command response")
        require(not active_writes, "bounded continuation active writes")
        return machine, instructions[0]

    ready_seen = []

    def signal_peripheral_ready(core, reg, pc):
        if pc == 0x2000066A and not ready_seen:
            ready_seen.append(pc)
            core.mem_write(0x5DFF0020, pack("<I", 1))

    _, ready_instructions = execute(0x1F, bytes(16), 1000000,
                                    signal_peripheral_ready)
    require(ready_seen == [0x2000066A], "peripheral ready injection")
    require(ready_instructions == 14402, "peripheral ready instruction count")

    completion_instructions = []
    for state in (0, 1, 2):
        completion_seen = []

        def signal_async_completion(core, reg, pc, state=state):
            if pc == 0x16930 and not completion_seen:
                completion_seen.append(pc)
                core.mem_write(RAM + 0x1016, bytes([state]))

        _, instructions = execute(0xB2, bytes(16), 50000,
                                  signal_async_completion)
        require(completion_seen == [0x16930], "asynchronous completion injection")
        completion_instructions.append(instructions)
    require(completion_instructions == [917, 917, 917],
            "asynchronous completion instruction counts")

    memory_machine, memory_instructions = execute(0xB4, b"\xff" * 16, 700000)
    tested = bytes(memory_machine.u.mem_read(RAM + 0xC000, 0x4000))
    require(tested == b"\xff" * len(tested), "extended memory-test final pattern")
    require(memory_instructions == 655978, "extended memory-test instruction count")

    return {
        "executed_cases": 5,
        "peripheral_ready": {
            "modeled_status_bit": 0,
            "returned": True,
            "instructions": ready_instructions,
        },
        "asynchronous_completion": {
            "non_busy_states": [0, 1, 2],
            "returned_cases": len(completion_instructions),
            "instructions_by_state": completion_instructions,
        },
        "extended_memory_test": {
            "bytes": len(tested),
            "patterns": 4,
            "returned": True,
            "instructions": memory_instructions,
            "final_pattern_verified_across_full_region": True,
        },
        "active_record_write_events": 0,
        "third_word_write_events": 0,
    }


def probe_vector_nonzero_state_sweep(image, handlers):
    """Run every vector after changing non-pointer zero RAM to four patterns."""
    from unicorn import (UC_HOOK_MEM_INVALID, UC_HOOK_MEM_WRITE, UC_PROT_ALL)

    patterns = (0x01, 0x55, 0xAA, 0xFF)
    cases = []
    active_writes = []
    protected_pointer_words = None
    modified_zero_bytes = None
    for pattern in patterns:
        returned = bounded = 0
        for handler in handlers:
            machine = initialized(image)
            core, reg = machine.u, machine.reg
            core.mem_protect(0, len(image), UC_PROT_ALL)
            core.mem_map(RAM + 0x10000, 0x20000)

            ram = bytearray(core.mem_read(RAM, 0x10000))
            protected = set()
            pointer_words = 0
            for offset in range(0, len(ram) - 3, 4):
                value = unpack_from("<I", ram, offset)[0]
                if (0 < value < len(image) or RAM <= value < RAM + 0x40000
                        or 0x40000000 <= value < 0x60000000
                        or 0xE0000000 <= value < 0xE0100000):
                    protected.update(range(offset, offset + 4))
                    pointer_words += 1
            changed = 0
            for offset, value in enumerate(ram):
                if (value == 0 and offset not in protected
                        and not 0x3930 <= offset < 0x393C):
                    ram[offset] = pattern
                    changed += 1
            if protected_pointer_words is None:
                protected_pointer_words = pointer_words
                modified_zero_bytes = changed
            require((pointer_words, changed)
                    == (protected_pointer_words, modified_zero_bytes),
                    "stable vector nonzero-state mutation extent")
            core.mem_write(RAM, bytes(ram))
            core.mem_write(ACTIVE, pack("<3I", 0x11111111, 0x22222222, 0x33333333))

            mapped_pages = set()

            def map_synthetic_page(uc, access, address, size, value, user):
                page = address & ~0xFFF
                if page in mapped_pages:
                    return False
                try:
                    uc.mem_map(page, 0x1000)
                    uc.mem_write(page, bytes([pattern]) * 0x1000)
                except Exception:
                    return False
                mapped_pages.add(page)
                return True

            def capture_write(uc, access, address, size, value, user):
                active_writes.append((pattern, handler, address - ACTIVE, size))

            core.hook_add(UC_HOOK_MEM_INVALID, map_synthetic_page)
            core.hook_add(UC_HOOK_MEM_WRITE, capture_write,
                          begin=ACTIVE, end=ACTIVE + 11)
            core.reg_write(reg.UC_ARM_REG_SP, RAM + 0x2F000)
            core.reg_write(reg.UC_ARM_REG_LR, 0x1001)
            core.emu_start(handler | 1, 0x1000, count=10000)
            if core.reg_read(reg.UC_ARM_REG_PC) == 0x1000:
                returned += 1
            else:
                bounded += 1
        require((returned, bounded) == (23, 14),
                "vector nonzero-state return counts")
        cases.append({"byte_pattern": pattern, "returned_handlers": returned,
                      "bounded_handlers": bounded})

    require(protected_pointer_words == 520 and modified_zero_bytes == 62104,
            "vector nonzero-state mutation census")
    require(not active_writes, "nonzero-state vector active writes")
    return {
        "byte_patterns": list(patterns),
        "handlers_per_pattern": len(handlers),
        "executed_cases": len(patterns) * len(handlers),
        "instruction_bound_per_handler": 10000,
        "protected_pointer_words": protected_pointer_words,
        "modified_zero_bytes_per_case": modified_zero_bytes,
        "cases": cases,
        "active_record_write_events": 0,
        "third_word_write_events": 0,
        "scope": "Initialized pointer-like aligned words were preserved; every other zero RAM byte "
                 "outside the active triple and first-use synthetic peripheral pages received one "
                 "uniform nonzero pattern. These are stress states, not observed camera states.",
    }


def probe_vector_handler_census(image):
    """Execute every distinct second-image vector target with zeroed state."""
    from unicorn import (UC_HOOK_CODE, UC_HOOK_MEM_INVALID, UC_HOOK_MEM_WRITE,
                         UC_PROT_ALL)
    from check_sric_gyro_path import pins, tick

    entries = [unpack_from("<I", image, 0x8004 + index * 4)[0]
               for index in range(255)]
    valid = [value for value in entries
             if value & 1 and 0x8400 <= value - 1 < len(image)]
    handlers = sorted({value - 1 for value in valid})
    require(len(valid) == 151 and len(handlers) == 37,
            "second-image vector target census")

    returned = bounded = 0
    bounded_handlers = set()
    helper_calls_by_handler = {}
    active_writes = []
    for handler in handlers:
        machine = initialized(image)
        core, reg = machine.u, machine.reg
        core.mem_protect(0, len(image), UC_PROT_ALL)
        core.mem_map(RAM + 0x10000, 0x20000)
        mapped_pages = set()
        helper_calls = [0]

        def map_synthetic_page(uc, access, address, size, value, user):
            page = address & ~0xFFF
            if page in mapped_pages:
                return False
            try:
                uc.mem_map(page, 0x1000)
            except Exception:
                return False
            mapped_pages.add(page)
            return True

        def capture_write(uc, access, address, size, value, user):
            active_writes.append((handler, address - ACTIVE, size))

        def capture_code(uc, pc, size, user):
            if pc == 0xA070:
                helper_calls[0] += 1

        core.hook_add(UC_HOOK_MEM_INVALID, map_synthetic_page)
        core.hook_add(UC_HOOK_MEM_WRITE, capture_write,
                      begin=ACTIVE, end=ACTIVE + 11)
        core.hook_add(UC_HOOK_CODE, capture_code)
        core.mem_write(ACTIVE, pack("<3I", 0x11111111, 0x22222222, 0x33333333))
        core.reg_write(reg.UC_ARM_REG_SP, RAM + 0x2F000)
        core.reg_write(reg.UC_ARM_REG_LR, 0x1001)
        core.emu_start(handler | 1, 0x1000, count=10000)
        if core.reg_read(reg.UC_ARM_REG_PC) == 0x1000:
            returned += 1
        else:
            bounded += 1
            bounded_handlers.add(handler)
            helper_calls_by_handler[handler] = helper_calls[0]

    require((returned, bounded) == (24, 13), "vector handler return counts")
    require(not active_writes, "zero-state vector active writes")
    nonzero_state_sweep = probe_vector_nonzero_state_sweep(image, handlers)

    self_loop_handlers = {
        handler for handler in bounded_handlers
        if unpack_from("<H", image, handler)[0] == 0xE7FE
    }
    service_loop_handlers = {
        handler for handler in bounded_handlers
        if helper_calls_by_handler[handler] == 909
    }
    reset_handlers = bounded_handlers - self_loop_handlers - service_loop_handlers
    require(len(self_loop_handlers) == 10, "direct self-loop handlers")
    require(len(service_loop_handlers) == 2, "service-loop handlers")
    require(len(reset_handlers) == 1, "reset handoff handler")
    require(sum(value - 1 in self_loop_handlers for value in valid) == 124,
            "direct self-loop vector entries")
    require(sum(value - 1 in service_loop_handlers for value in valid) == 2,
            "service-loop vector entries")
    require(sum(value - 1 in reset_handlers for value in valid) == 1,
            "reset vector entry")

    reset_handler = next(iter(reset_handlers))
    reset_machine = initialized(image)
    reset_core, reset_reg = reset_machine.u, reset_machine.reg
    reset_core.mem_map(RAM + 0x10000, 0x20000)
    reset_mapped = set()
    reset_writes = []
    reset_seen = []
    reset_ready_address = unpack_from("<I", image, 0xB738)[0]
    runtime_entry = unpack_from("<I", image, 0xB768)[0] & ~1

    def map_reset_page(uc, access, address, size, value, user):
        page = address & ~0xFFF
        if page in reset_mapped:
            return False
        try:
            uc.mem_map(page, 0x1000)
        except Exception:
            return False
        reset_mapped.add(page)
        return True

    def continue_reset(uc, pc, size, user):
        if pc == 0xB6C6 and not reset_seen:
            reset_seen.append("ready")
            uc.mem_write(reset_ready_address, pack("<I", 1))
        elif pc == runtime_entry:
            reset_seen.append("entry")
            uc.emu_stop()

    def capture_reset_write(uc, access, address, size, value, user):
        reset_writes.append((address - ACTIVE, size))

    reset_core.hook_add(UC_HOOK_MEM_INVALID, map_reset_page)
    reset_core.hook_add(UC_HOOK_CODE, continue_reset)
    reset_core.hook_add(UC_HOOK_MEM_WRITE, capture_reset_write,
                        begin=ACTIVE, end=ACTIVE + 11)
    reset_core.reg_write(reset_reg.UC_ARM_REG_SP, RAM + 0x2F000)
    reset_core.reg_write(reset_reg.UC_ARM_REG_LR, 0x1001)
    reset_core.emu_start(reset_handler | 1, 0, count=50000)
    require(reset_seen == ["ready", "entry"], "reset runtime handoff")
    require(reset_core.reg_read(reset_reg.UC_ARM_REG_PC) == runtime_entry,
            "reset runtime entry stop")
    require(not reset_writes, "reset handoff active writes")

    positive = initialized(image)
    positive.u.mem_write(ACTIVE, pack("<3i", 17, 19, 23))
    pins(positive, 1, 0)
    events = accesses(positive, lambda: tick(positive, (31, -43)))
    write_offsets = [event["offset"] for event in events if event["kind"] == "write"]
    require(write_offsets == [0, 4], "vector positive-control writes")
    require(unpack("<3i", positive.u.mem_read(ACTIVE, 12))[2] == 23,
            "vector positive-control third word")

    return {
        "vector_table_words": 256,
        "valid_vector_entries": len(valid),
        "reserved_or_nonhandler_entries": len(entries) - len(valid),
        "unique_handlers": len(handlers),
        "zero_state_returned_handlers": returned,
        "zero_state_bounded_handlers": bounded,
        "instruction_bound_per_handler": 10000,
        "zero_state_active_write_events": len(active_writes),
        "positive_control_write_offsets": write_offsets,
        "positive_control_third_word_preserved": True,
        "nonzero_state_sweep": nonzero_state_sweep,
        "bounded_handler_classification": {
            "reset_handoff_handlers": len(reset_handlers),
            "reset_vector_entries": 1,
            "reset_modeled_ready_words": 1,
            "reset_reached_runtime_entry": True,
            "direct_self_loop_handlers": len(self_loop_handlers),
            "direct_self_loop_vector_entries": 124,
            "service_loop_handlers": len(service_loop_handlers),
            "service_loop_vector_entries": 2,
            "service_helper_calls_per_10000_instructions": sorted(
                helper_calls_by_handler[handler] for handler in service_loop_handlers),
            "active_record_write_events": 0,
            "all_bounded_handlers_classified": True,
        },
    }


def probe_reset_reinitialization(image):
    """Run the reset handoff through second-image initialization again."""
    from unicorn import (UC_HOOK_CODE, UC_HOOK_MEM_INVALID, UC_HOOK_MEM_WRITE)

    reset_handler = (unpack_from("<I", image, 0x8004)[0] & ~1)
    reset_ready_address = unpack_from("<I", image, 0xB738)[0]
    cases = ((17, 19, 23), (-1, -2, -3),
             (0x12345678, -1234567, 0x07654321))
    results = []
    for initial in cases:
        machine = initialized(image)
        core, reg = machine.u, machine.reg
        core.mem_map(RAM + 0x10000, 0x20000)
        mapped_pages = set()
        ready_seen = []
        active_writes = []
        core.mem_write(ACTIVE, pack("<3i", *initial))

        def map_synthetic_page(uc, access, address, size, value, user):
            page = address & ~0xFFF
            if page in mapped_pages:
                return False
            try:
                uc.mem_map(page, 0x1000)
            except Exception:
                return False
            mapped_pages.add(page)
            return True

        def continue_reset(uc, pc, size, user):
            if pc == 0xB6C6 and not ready_seen:
                ready_seen.append(pc)
                uc.mem_write(reset_ready_address, pack("<I", 1))

        def capture_write(uc, access, address, size, value, user):
            active_writes.append((uc.reg_read(reg.UC_ARM_REG_PC),
                                  address - ACTIVE, size, value))

        core.hook_add(UC_HOOK_MEM_INVALID, map_synthetic_page)
        core.hook_add(UC_HOOK_CODE, continue_reset)
        core.hook_add(UC_HOOK_MEM_WRITE, capture_write,
                      begin=ACTIVE, end=ACTIVE + 11)
        core.reg_write(reg.UC_ARM_REG_SP, RAM + 0x2F000)
        core.reg_write(reg.UC_ARM_REG_LR, 0x1001)
        core.emu_start(reset_handler | 1, 0x84E8, count=200000)
        result = unpack("<3i", core.mem_read(ACTIVE, 12))
        require(ready_seen == [0xB6C6], "reset reinitialization ready injection")
        require(core.reg_read(reg.UC_ARM_REG_PC) == 0x84E8,
                "reset reinitialization stop")
        require(result == (0, 0, 0), "reset reinitializes active triple")
        require([(offset, size, value) for _, offset, size, value in active_writes]
                == [(0, 4, 0), (4, 4, 0), (8, 4, 0)],
                "reset active triple zero writes")
        require({pc for pc, _, _, _ in active_writes} == {0x84C0},
                "reset zero-fill writer")
        results.append({"initial": list(initial), "result": list(result)})

    return {
        "executed_cases": len(results),
        "cases": results,
        "write_offsets": [0, 4, 8],
        "write_bytes_each": 4,
        "single_zero_fill_instruction": True,
        "reset_handoff_reaches_second_image_initialization": True,
        "active_words_preserved_across_reset": False,
    }


def audit_command_dispatch(image):
    """Bound every registered command handler and watch the active triple.

    Some handlers wait for hardware state that is not modeled.  Those cases
    still contribute their first 5,000 instructions to the write watch, but
    are reported separately from handlers that return normally.
    """
    from unicorn import UC_HOOK_MEM_INVALID, UC_HOOK_MEM_WRITE, UC_PROT_ALL

    table_start, table_stop = 0x181A4, 0x182E4
    rows = [unpack_from("<II", image, offset)
            for offset in range(table_start, table_stop, 8)]
    require(len(rows) == 40, "command table size")
    require(len({tag for tag, _ in rows}) == len(rows), "command tags are unique")
    require(all(tag <= 0xFF and handler & 1 and 0x8000 <= handler < len(image)
                for tag, handler in rows), "command table entries")
    require(unpack_from("<I", image, table_stop)[0] == 0xFFFFFFFF,
            "command table terminator")

    patterns = (bytes(16), bytes(range(16)), b"\xff" * 16)
    returned_by_pattern = []
    bounded_by_pattern = []
    bounded_handlers = set()
    active_writes = []
    for pattern_index, payload in enumerate(patterns):
        returned = bounded = 0
        for tag, handler in rows:
            machine = initialized(image)
            machine.u.mem_protect(0, len(image), UC_PROT_ALL)
            mapped_pages = set()

            def map_synthetic_page(core, access, address, size, value, user):
                page = address & ~0xFFF
                if page in mapped_pages:
                    return False
                try:
                    core.mem_map(page, 0x1000)
                except Exception:
                    return False
                mapped_pages.add(page)
                return True

            def capture_write(core, access, address, size, value, user):
                active_writes.append((pattern_index, tag, address - ACTIVE, size))

            machine.u.hook_add(UC_HOOK_MEM_INVALID, map_synthetic_page)
            machine.u.hook_add(UC_HOOK_MEM_WRITE, capture_write,
                               begin=ACTIVE, end=ACTIVE + 11)
            machine.u.mem_write(RAM + 0x8000, bytes([tag, 0, len(payload)]) + payload)
            try:
                machine.run(0xBB20, RAM + 0x8000)
                returned += 1
            except ValueError as error:
                require(str(error) == "SRIC return", "bounded command failure kind")
                bounded += 1
                bounded_handlers.add(handler)
        returned_by_pattern.append(returned)
        bounded_by_pattern.append(bounded)

    require(returned_by_pattern == [38, 38, 37], "command return counts")
    require(bounded_by_pattern == [2, 2, 3], "bounded command counts")
    require(len(bounded_handlers) == 3, "bounded command handler count")
    require(not active_writes, "command handlers do not write active triple")
    return {
        "registered_handlers": len(rows),
        "payload_patterns": len(patterns),
        "executed_cases": len(rows) * len(patterns),
        "returned_cases_by_pattern": returned_by_pattern,
        "bounded_cases_by_pattern": bounded_by_pattern,
        "unique_bounded_handlers": len(bounded_handlers),
        "instruction_bound_per_case": 5000,
        "active_record_write_events": len(active_writes),
        "third_word_write_events": 0,
        "synthetic_unmapped_pages_created_on_demand": True,
        "bounded_continuations": probe_bounded_command_continuations(image),
    }


def accesses(machine, action):
    """Return active-word reads and writes made by one original-code call."""
    from unicorn import UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_READ

    events = []

    def capture(core, kind, address, size, value, user):
        events.append({"kind": "read" if kind == UC_MEM_READ else "write",
                       "pc": hex(core.reg_read(machine.reg.UC_ARM_REG_PC)),
                       "offset": address - ACTIVE, "bytes": size})

    read_hook = machine.u.hook_add(UC_HOOK_MEM_READ, capture,
                                   begin=ACTIVE, end=ACTIVE + 11)
    write_hook = machine.u.hook_add(UC_HOOK_MEM_WRITE, capture,
                                    begin=ACTIVE, end=ACTIVE + 11)
    action()
    machine.u.hook_del(read_hook)
    machine.u.hook_del(write_hook)
    return events


def configure_outputs(machine):
    for index, offset in enumerate(POINTER_SLOTS):
        machine.u.mem_write(RAM + offset, pack("<I", OUTPUT + 4 * index))
    machine.u.mem_write(OUTPUT, b"\xa5" * (4 * len(POINTER_SLOTS)))


def apply_trial(image, initial, pending):
    machine = initialized(image)
    configure_outputs(machine)
    machine.u.mem_write(ACTIVE, pack("<3i", *initial))
    machine.u.mem_write(STATUS, b"\0")
    machine.u.mem_write(LATCH, b"\0")
    request = (0x1E, pack(">3i4x", *pending))
    require(machine.dispatch(request) == bytes(16), "staged acknowledgement")
    require(unpack("<3i", machine.u.mem_read(STAGED, 12)) == pending, "staged words")
    events = accesses(machine, lambda: machine.run(0x12986))
    result = unpack("<3i", machine.u.mem_read(ACTIVE, 12))
    expected = ((*pending[:2], initial[2]) if any(pending) else initial)
    require(result == expected, "third active word changed")
    require(machine.u.mem_read(STATUS, 1)[0] & 3 == (3 if any(pending) else 0),
            "apply status")
    return {"initial": list(initial), "pending": list(pending), "result": list(result),
            "status_low_two_bits": machine.u.mem_read(STATUS, 1)[0] & 3,
            "write_offsets": sorted({e["offset"] for e in events if e["kind"] == "write"})}


def verify(decoded: bytes) -> dict:
    require(sha256(decoded).hexdigest() == DECODED, "expected K-3 III 2.20 decoded.bin")
    image = decoded[SRIC:SRIC + 122880]

    # These are every literal occurrence of the active record's base address.
    # This does not rule out an address computed indirectly, so the result is
    # reported separately from the executed producer and consumer paths below.
    needle = pack("<I", ACTIVE)
    direct = []
    start = 0
    while True:
        offset = image.find(needle, start)
        if offset < 0:
            break
        direct.append(offset)
        start = offset + 1
    require(direct == [0xCD44, 0x12AAC, 0x12EFC, 0x16168], "active literal references")

    machine = initialized(image)
    initial = unpack("<3i", machine.u.mem_read(ACTIVE, 12))
    require(initial == (0, 0, 0), "startup active words")

    # 0x12b62 calls the original four-value mean twice.  Only the first two
    # words are written; the third word remains at its initialized value.
    histories = ((31, 33, 35, 37), (-43, -41, -39, -37))
    machine.u.mem_write(RAM + 0x3948, pack("<4i", *histories[0]))
    machine.u.mem_write(RAM + 0x3958, pack("<4i", *histories[1]))
    mean_events = accesses(machine, lambda: machine.run(0x12B62))
    means = unpack("<3i", machine.u.mem_read(ACTIVE, 12))
    require(means == (34, -40, 0), "active means")
    mean_writes = [e for e in mean_events if e["kind"] == "write"]
    require([(e["pc"], e["offset"], e["bytes"]) for e in mean_writes] ==
            [("0x12b6e", 0, 4), ("0x12b7a", 4, 4)], "mean write set")

    cases = [
        ((17, 19, 23), (0, 0, 99)),
        ((1, 2, -17), (0, 0, -1)),
        ((1, 2, 31), (0, 0, 0)),
        ((1, 2, 41), (5, 0, 0)),
        ((1, 2, -51), (0, -5, 0)),
        ((1, 2, 61), (7, -9, 2**31 - 1)),
        ((1, 2, -71), (7, -9, -2**31)),
    ]
    trials = [apply_trial(image, initial_words, pending) for initial_words, pending in cases]
    require({tuple(row["write_offsets"]) for row in trials if any(row["pending"])} == {(0, 4)},
            "apply writes only two active words")
    require(trials[2]["write_offsets"] == [], "zero triple keeps active record")

    # The status snapshot copies the two generated means, not the third word.
    machine = initialized(image)
    machine.u.mem_write(ACTIVE, pack("<3i", 17, 19, 23))
    machine.u.mem_write(OUTPUT, bytes(64))
    status_events = accesses(machine, lambda: machine.run(0x15DDC, OUTPUT))
    require(unpack("<2i", machine.u.mem_read(OUTPUT + 52, 8)) == (17, 19),
            "status active means")
    require({e["offset"] for e in status_events} == {0, 4}, "status omits third word")

    # Command 0x42 is the one observed path that reads and publishes all three.
    payload = []
    reply_events = accesses(machine, lambda: payload.append(machine.dispatch((0x42, bytes(16)))))
    require(payload == [pack(">3iB3x", 17, 19, 23, 0)], "response triple")
    require({e["offset"] for e in reply_events} == {0, 4, 8}, "response reads triple")

    command_dispatch = audit_command_dispatch(image)
    vector_handlers = probe_vector_handler_census(image)
    reset_reinitialization = probe_reset_reinitialization(image)
    direct_reference_census = probe_direct_reference_census(image)

    return {
        "active_address": hex(ACTIVE),
        "startup_words": list(initial),
        "direct_base_literal_offsets": [hex(x) for x in direct],
        "mean_producer": {"function": "0x12b62", "histories": [list(x) for x in histories],
                          "result": list(means), "write_events": mean_writes},
        "staged_apply": {"function": "0x12986", "cases": trials,
                         "nonzero_write_offsets": [0, 4], "third_preserved_cases": len(trials)},
        "status_snapshot": {"function": "0x15ddc", "read_offsets": [0, 4],
                            "output_offsets": [52, 56]},
        "response_0x42": {"function": "0xcaf8", "read_offsets": [0, 4, 8],
                          "third_payload_offset": 8},
        "direct_reference_census": direct_reference_census,
        "command_dispatch_audit": command_dispatch,
        "vector_handler_census": vector_handlers,
        "reset_reinitialization_probe": reset_reinitialization,
        "scope": "Original second-image startup and selected producer, apply, status and response "
                 "paths on synthetic RAM. Exact direct base-address literals and every registered "
                 "command handler were audited. The three short-budget handlers were continued "
                 "with a modeled ready bit, three non-busy states and a sufficient memory-test "
                 "budget. All 37 distinct vector targets were bounded under zeroed synthetic state "
                 "and the known sample handler was used as a write-hook positive control. The 13 "
                 "bounded targets were classified as one reset handoff, ten direct self-loops and "
                 "two service loops. Replaying the reset handoff through second-image initialization "
                 "zeroed all three active words in three cases. All 29 direct literal-load references "
                 "were executed and wrote only offsets zero and four. A four-pattern nonzero-state "
                 "stress sweep covered all 37 vector targets without active-record writes. Physical "
                 "reset triggering and timing, timeout branches, physically reachable periodic states, "
                 "a pointer computed from another base or supplied at runtime, physical meaning, units "
                 "and live values remain unverified.",
    }

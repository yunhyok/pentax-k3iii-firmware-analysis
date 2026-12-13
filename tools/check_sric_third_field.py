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
        "command_dispatch_audit": command_dispatch,
        "scope": "Original second-image startup and selected producer, apply, status and response "
                 "paths on synthetic RAM. Exact direct base-address literals and every registered "
                 "command handler were audited. Hardware-waiting paths are instruction-bounded; "
                 "interrupt or periodic code, an address computed indirectly elsewhere, physical "
                 "meaning, units and live values remain unverified.",
    }

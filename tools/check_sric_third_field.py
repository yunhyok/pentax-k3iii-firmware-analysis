"""Audit the third word of the K-3 III 2.20 SRIC filter response.

The replay uses only synthetic RAM and peripheral mappings.  It distinguishes
the two generated filter means from the third active word, without assigning
physical sensor names or units to any of them.
"""
from hashlib import sha256
from struct import pack, unpack

from check_peripheral_records import DECODED, RAM, SRIC, require
from check_sric_gyro_path import initialized
from check_sric_link import ACTIVE, STATUS

STAGED = RAM + 0x393C
LATCH = RAM + 0xF12
OUTPUT = RAM + 0xA000
POINTER_SLOTS = (0xBF8, 0xBFC, 0xC60, 0xC64, 0xC7C, 0xC80,
                 0xC94, 0xC98, 0xB64, 0xB68, 0xC68)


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
        "scope": "Original second-image startup and selected producer, apply, status and response "
                 "paths on synthetic RAM. Exact direct base-address literals audited. An address "
                 "computed indirectly elsewhere, physical meaning, units and live values remain unverified.",
    }

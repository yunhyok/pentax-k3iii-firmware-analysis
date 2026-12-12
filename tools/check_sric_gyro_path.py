"""K-3 III 2.20 SRIC vector 32, sample history and queued filter data.

Run only in Unicorn. All peripheral pages are synthetic memory. The one
transport stub in Sric.dispatch captures responses before transmission.
"""
from hashlib import sha256
from struct import pack, unpack, unpack_from

from check_peripheral_records import DECODED, RAM, SRIC, expand, require, u32
from check_sric_link import ACTIVE, STATUS, Sric

SOURCE, SELECTOR, COUNTER = 0x400C0700, RAM + 0xED4, RAM + 0xE44
PINS = (0x400C0100, 0x400C0200)
INPUTS = (0x40214110, 0x40214150)
HANDLER = 0xFCEA
PAGES = (0x400C0000, 0x40114000, 0x40158000, 0x40214000, 0x40359000, 0x43800000, 0x43808000)


def initialized(image):
    from unicorn import UC_PROT_EXEC, UC_PROT_READ

    m = Sric(image)
    u = m.u
    u.mem_protect(0, len(image), UC_PROT_READ | UC_PROT_EXEC)
    u.reg_write(m.reg.UC_ARM_REG_SP, u32(image, 0x8000))
    u.emu_start(0x8401, 0x84E8, count=100000)
    require(u.reg_read(m.reg.UC_ARM_REG_PC) == 0x84E8, "second runtime")
    table = 0x8434 + u32(image, 0x8434)
    src, dst, size, _ = unpack_from("<4I", image, table + 16)
    expected, _ = expand(image[src:u32(image, table + 32)], size)
    require(u.mem_read(dst, size) == expected, "independent pointer table expansion")
    require(unpack_from("<2I", expected, RAM + 0xC88 - dst) == INPUTS, "sample pointers")
    require(unpack_from("<2I", image, 0x18078) == PINS, "signal pointers")
    require(u32(image, 0x18074 + 7 * 4) == SOURCE, "source pointer")
    for page in PAGES:
        u.mem_map(page, 4096)
    return m


def select_input(m, raw):
    m.u.mem_write(SOURCE, bytes([raw]))
    m.run(0xDB3C)
    require(m.u.mem_read(SELECTOR, 1)[0] == raw & 7, "selection from port 7")


def pins(m, a, b):
    m.u.mem_write(PINS[0], bytes([a << 6]))
    m.u.mem_write(PINS[1], bytes([b << 3]))


def tick(m, pair):
    for address, value in zip(INPUTS, pair):
        m.u.mem_write(address, pack("<i", value))
    m.run(HANDLER)


def readback(m, pair, bit):
    require(m.dispatch((0x42, bytes(16))) == pack(">3iB3x", *pair, 23, bit), "filter response")


def mean(values):
    total = sum(values)
    return (1 if total >= 0 else -1) * (abs(total) // 4)


def signed32(n):
    return (n + 2**31) % 2**32 - 2**31


def sequence(image, selector, samples):
    m = initialized(image)
    select_input(m, selector)
    m.u.mem_write(ACTIVE, pack("<3i", 17, 19, 23))
    history = []
    results = []
    for pair in samples:
        # Only the selected signal rises. The other toggles in the opposite direction.
        pins(m, int(selector != 7), int(selector == 7))
        tick(m, pair)
        if not history:
            history = [tuple(signed32(x * 4) for x in pair)] * 4
        else:
            history = [pair, *history[:3]]
        fields = list(zip(*history))
        expected = [mean(field) for field in fields]
        results.append(expected)
        for step in ("rising", "held", "falling"):
            if step == "falling":
                pins(m, int(selector == 7), int(selector != 7))
            if step != "rising":
                tick(m, (12345, -54321))
            require(unpack("<8i", m.u.mem_read(RAM + 0x3948, 32)) == fields[0] + fields[1],
                    "history " + step)
            # A separate status builder copies both histories and means, omitting word 2.
            out = RAM + 0xA000
            m.u.mem_write(out, b"\xa5" * 64)
            m.run(0x15DDC, out)
            require(m.u.mem_read(out + 2, 2) == pack("<H", 64)
                    and m.u.mem_read(out + 20, 44) == pack("<10i", *fields[0], *fields[1],
                                                         *expected) + b"\xa5" * 4,
                    "status snapshot " + step)
            readback(m, expected, 1)
    return results


def collision(image, start, pending, expected, bit, calls=1):
    from unicorn import UC_HOOK_CODE

    m = initialized(image)
    u = m.u
    require(u32(u.mem_read(COUNTER, 4), 0) == 0, "initial counter")
    if start:
        u.mem_write(COUNTER, pack("<I", start))
    u.mem_write(ACTIVE, pack("<3i", 17, 19, 23))
    require(m.dispatch((0x1E, pack(">3i4x", *pending))) == bytes(16), "staged response")
    applied = []

    def capture(core, pc, size, user):
        applied.append((u32(core.mem_read(COUNTER, 4), 0), unpack("<3i", core.mem_read(ACTIVE, 12))))

    u.hook_add(UC_HOOK_CODE, capture, begin=0x12986, end=0x12986)
    sample = start if calls == 1 else 1999
    for counter in range(start, start + calls):
        pins(m, int(counter == sample), 0)
        tick(m, (31, -43))
        require(u32(u.mem_read(COUNTER, 4), 0) == counter + 1, "handler count")
        if counter < sample:
            require(u.mem_read(STATUS, 1)[0] & 1 == 0, "early status")
    due = sample == 1999
    require(applied == ([(1999, (124, -172, 23))] if due else []), "sample before restore")
    require(u.mem_read(RAM + 0xF12, 1)[0] == int(due), "latch")
    history = pending[:2] if due else expected
    require(unpack("<8i", u.mem_read(RAM + 0x3948, 32)) == (history[0],) * 4 + (history[1],) * 4,
            "post-restore history")
    readback(m, expected, bit)


def verify(decoded: bytes) -> dict:
    require(sha256(decoded).hexdigest() == DECODED, "expected K-3 III 2.20 decoded.bin")
    image = decoded[SRIC:SRIC + 122880]
    require(u32(image, 0x8000 + 32 * 4) == HANDLER + 1, "vector 32")
    m = initialized(image)
    for raw in range(256):
        select_input(m, raw)
        selector = raw & 7
        for a, b in ((0, 0), (0, 1), (1, 0), (1, 1)):
            pins(m, a, b)
            require(m.run(0xDCF0) == (b if selector == 7 else a), "input selection")
    for left, right, bypass in ((1, 0, 0), (0, 1, 0), (1, 1, 0), (0, 0, 32)):
        m = initialized(image)
        m.u.mem_write(RAM + 0xE4D, bytes([left, right]))
        m.u.mem_write(RAM + 0xEB9, bytes([bypass]))
        m.u.mem_write(ACTIVE, pack("<3i", 17, 19, 23))
        pins(m, 1, 0)
        tick(m, (31, -43))
        readback(m, (17, 19), 0)
    samples = [(31, -43), (33, -41), (35, -39), (37, -37), (39, -35)]
    results = sequence(image, 0, samples)
    require(sequence(image, 7, samples) == results, "different inputs, same sample path")
    extremes = [(2**29, -2**29 - 1)] + [(2**31 - 1, -2**31)] * 4
    limits = sequence(image, 7, extremes)
    require(limits[-1] == list(extremes[-1]), "wide sum")
    for start in (1998, 2000):
        collision(image, start, (7, -9, 99), (124, -172), 1)
    collision(image, 0, (7, -9, 99), (7, -9), 1, calls=2001)
    collision(image, 1999, (0, 0, 99), (0, 0), 1)
    collision(image, 1999, (0, 0, 0), (124, -172), 0)
    return {
        "vector": 32, "handler": hex(HANDLER), "sample_addresses": [hex(p) for p in INPUTS],
        "signal": {"source": hex(SOURCE), "initialize": "0xdb3c", "mask": 7,
                   "selector": hex(SELECTOR), "cases": 256 * 4, "default": "0x400c0100 bit 6",
                   "selector_7": "0x400c0200 bit 3", "transition": "rising", "blocked_cases": 4},
        "history": {"update": "0x12b7e", "mean": "0x10cc0", "initial_factor": 4, "length": 4,
                    "inputs": [list(pair) for pair in samples], "responses_first_two": results,
                    "rounding": "toward zero", "snapshot": "0x15ddc", "field_offsets": [20, 36, 52, 56],
                    "wrapped_seed": limits[0], "wide_sum_result": limits[-1]},
        "overlap": {"continuous_calls": 2001, "entry_counter": 1999, "adjacent_controls": [1998, 2000],
                    "before_restore": [124, -172, 23], "after_restore": [7, -9, 23],
                    "third_only": [0, 0, 23, 1], "all_zero": [124, -172, 23, 0]},
        "limits": "Synthetic peripheral pages and RAM, direct calls to the vector target. "
                  "No physical sensor identity, axes, timing or purpose of the third field established.",
    }

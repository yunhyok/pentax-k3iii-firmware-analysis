"""SRIC reset-to-main trace on synthetic memory. No device or file output."""
from struct import pack, unpack_from

from check_peripheral_records import RAM, SRIC, record, require, u32

PORT = 0x400C0100
VTOR = 0xE000ED08
READY = 0x43E60C84
MARK = 0x05820582
SWITCH, STAY = 0x05820001, 0x05820002
FIRST, SECOND = 0x1720, 0xF7C0


def machine(image):
    from unicorn import UC_ARCH_ARM, UC_MODE_MCLASS, UC_MODE_THUMB, Uc
    from unicorn.arm_const import UC_ARM_REG_SP

    cpu = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
    cpu.mem_map(0, len(image))
    cpu.mem_write(0, image)
    cpu.mem_map(RAM, 65536)
    cpu.mem_write(RAM, b"\xa5" * 65536)
    for address in (0x400C0000, 0x400F2000, 0x400F3000, 0x43E40000, 0x43E60000,
                    0x43800000, 0x43802000, 0xE000E000):
        cpu.mem_map(address, 4096)
    cpu.mem_write(READY, pack("<I", 1))
    cpu.reg_write(UC_ARM_REG_SP, u32(image, 0))
    return cpu


def word(cpu, address):
    return unpack_from("<I", cpu.mem_read(address, 4))[0]


def boots(image):
    from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE
    from unicorn.arm_const import UC_ARM_REG_PC, UC_ARM_REG_SP

    cpu = machine(image)
    entry = u32(image, 4)
    target = u32(image, 0x8004) & ~1
    sp1, sp2 = (u32(image, base) for base in (0, 0x8000))
    reads, writes, trace = [], [], []

    def observe(em, pc, size, user):
        trace.append((pc, em.reg_read(UC_ARM_REG_SP)))
        if pc in (FIRST, SECOND):
            em.emu_stop()

    def read(em, kind, addr, size, value, user):
        reads.append((em.reg_read(UC_ARM_REG_PC), size))

    def write(em, kind, addr, size, value, user):
        writes.append((addr, size, value))

    for pc in (0x16E0, FIRST, target, 0x84E8, SECOND):
        cpu.hook_add(UC_HOOK_CODE, observe, begin=pc, end=pc)
    cpu.hook_add(UC_HOOK_MEM_READ, read, begin=PORT, end=PORT + 3)
    for address in (RAM, VTOR):
        cpu.hook_add(UC_HOOK_MEM_WRITE, write, begin=address, end=address + 3)

    # Every row starts at the first reset handler. Restore register state,
    # all mapped I/O and RAM, including the untouched 16-byte prefix.
    context = cpu.context_save()
    ranges = [(a, bytes(cpu.mem_read(a, b + 1 - a))) for a, b, _ in cpu.mem_regions() if a]

    def trial(marker, port):
        cpu.context_restore(context)
        for address, data in ranges:
            cpu.mem_write(address, data)
        cpu.mem_write(RAM, pack("<I", marker))
        cpu.mem_write(PORT, pack("<I", port))
        reads.clear()
        writes.clear()
        trace.clear()
        cpu.emu_start(entry, 0x30000, count=100000)
        jump = marker != MARK and not port & 8
        expected = [(0x16E0, sp1)]
        if jump:
            expected += [(target, sp1), (0x84E8, sp1), (SECOND, sp2)]
        else:
            expected.append((FIRST, sp1))
        require(trace == expected and cpu.reg_read(UC_ARM_REG_PC) == expected[-1][0],
                "reset path and SP")
        require(reads == ([] if marker == MARK else [(0x20000CFC, 4)]), "short-circuit")
        stores = [(RAM, 4, SWITCH if jump else STAY)]
        if jump:
            stores.append((VTOR, 4, 0x8000))
        require(writes == stores and word(cpu, RAM) == stores[0][2], "state and vector stores")
        require(cpu.mem_read(RAM + 4, 12) == b"\xa5" * 12, "reserved prefix")
        if jump:
            require(cpu.mem_read(RAM + 16, 0x774) == image[0x1CCD8:0x1D44C], "second RAM copy")
        return int(trace[-1][0] == SECOND)

    counts = [sum(trial(marker, x) for x in range(256)) for marker in (0, MARK)]
    near = sum(trial(MARK ^ (1 << i), 0) for i in range(32))
    high = sum(trial(STAY, 1 << i) for i in range(8, 32))
    require(trial(SWITCH, 8) == 0 and trial(STAY, 0) == 1, "state reuse")
    # Negative control. A low ready indication holds execution in the first poll.
    cold = machine(image)
    cold.mem_write(READY, bytes(4))
    cold.emu_start(entry, FIRST, count=20000)
    require(cold.reg_read(UC_ARM_REG_PC) in (0x1332, 0x1334, 0x1336, 0x1338)
            and word(cold, RAM) == 0xA5A5A5A5, "unready peripheral")
    return {"entry": hex(entry & ~1), "stops": [hex(FIRST), hex(SECOND)],
            "input_word": hex(PORT), "input_mask": 8, "skip_read_marker": hex(MARK),
            "low_byte_cases_per_marker": 256, "second_entries_zero_then_marker": counts,
            "second_entries_single_marker_bit_changed": near,
            "second_entries_single_upper_input_bit": high,
            "second_entry_sp": hex(sp1), "second_main_sp": hex(sp2),
            "state_on_switch": hex(SWITCH), "state_on_stay": hex(STAY),
            "unready_stays_in_first_poll": True}


def handshake(image):
    """Replay the second image's two calls from 0xf8a8, with synthetic I/O."""
    from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ
    from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_PC

    timer = RAM + 0xDE8
    cpu = machine(image)
    cpu.mem_write(RAM, bytes(4))
    cpu.emu_start(u32(image, 4), SECOND, count=100000)
    require(cpu.reg_read(UC_ARM_REG_PC) == SECOND and word(cpu, RAM) == SWITCH, "second startup")
    context = cpu.context_save()
    baseline = bytes(cpu.mem_read(RAM, 65536))
    samples, calls, ticks, ports = [], [], [], []

    def supply(em, pc, size, user):
        nonlocal resume
        if pc == 0x1012E and resume:
            resume = False
        elif pc == 0xC4D6:
            # Only the transfer is replaced. Never contact a real peripheral.
            calls.append(em.reg_read(UC_ARM_REG_LR) & ~1)
            em.mem_write(RAM + 0x3668, bytes([reply]))
            em.reg_write(UC_ARM_REG_PC, em.reg_read(UC_ARM_REG_LR))
        elif pc in (0xD404, 0xD40A, 0xF8F8, 0x1012E):
            em.emu_stop()
        else:
            calls.append(pc)

    def sample(em, kind, address, size, value, user):
        expected, level = ports.pop(0)
        require(address == expected and size == 4, "selected input address")
        em.mem_write(address, pack("<I", level))

    for pc in (0x1012E, 0xC4D6, 0xD404, 0xD40A, 0xF8F8, 0xF8B6, 0xF8EE):
        cpu.hook_add(UC_HOOK_CODE, supply, begin=pc, end=pc)
    for address in (PORT, PORT + 0x100):
        cpu.hook_add(UC_HOOK_MEM_READ, sample, begin=address, end=address + 3)

    def trial(selector, phase, byte):
        nonlocal reply, resume
        reply = byte
        cpu.context_restore(context)
        cpu.mem_write(RAM, baseline)
        cpu.mem_write(RAM + 0xED4, bytes([selector]))
        cpu.mem_write(0x400C0000, bytes(4096))
        cpu.mem_write(0xE000ED0C, bytes(4))
        calls.clear()
        samples.clear()
        pin, high = (PORT + 0x100, 8) if selector == 7 else (PORT, 64)
        # Poll once on the last passing count and again just across the boundary.
        ports[:] = [(pin, 0), (pin, 0 if phase == 1 else high),
                    (pin, high), (pin, high if phase == 2 else 0)]
        ticks[:] = [301] + ([302] if phase == 1 else []) + [101] + ([102] if phase == 2 else [])
        expected = [0xD396] * (1 + (phase == 1)) + [0xD3BC] * (1 + (phase == 2))
        if phase not in (1, 2):
            if phase == 3:
                ports.extend([(PORT, 0), (PORT, 0)])
                ticks.extend([300, 301])
                expected.extend([0xF8E0, 0xF8E0])
            else:
                ports.append((PORT, 8))
            ports.extend([(PORT, 0), (PORT, 8)])
        # Stop before the timer getter. Supply elapsed interrupts by calling
        # the real vector, preserving the interrupted caller's registers.
        resume = False
        cpu.emu_start(0xF8A9, 0x30000, count=5000)
        while cpu.reg_read(UC_ARM_REG_PC) == 0x1012E:
            samples.append(cpu.reg_read(UC_ARM_REG_LR) & ~1)
            checkpoint = cpu.context_save()
            target = ticks.pop(0)
            before = word(cpu, timer)
            require(0 <= before <= target, "timer reset")
            cpu.reg_write(UC_ARM_REG_LR, 0x30001)
            for _ in range(target - before):
                cpu.emu_start(u32(image, 0x8000 + 128 * 4), 0x30000, count=30)
            require(word(cpu, timer) == target, "vector ticks")
            cpu.context_restore(checkpoint)
            resume = True
            cpu.emu_start(0x1012F, 0x30000, count=5000)
        require(not ticks and not ports and samples == expected, "timed poll order")
        if phase in (1, 2):
            require(calls == [0xF8B6] and cpu.reg_read(UC_ARM_REG_PC) == 0xF8F8
                    and word(cpu, RAM) == SWITCH, "timeout skips second call")
            return None
        require(calls == [0xF8B6] + ([] if phase == 3 else [0xF8CC]) + [0xF8EE, 0xD3DC],
                "optional and final transfer order")
        marked = word(cpu, RAM) == MARK
        require(marked == (byte == 127) and word(cpu, RAM) == (MARK if marked else STAY)
                and cpu.reg_read(UC_ARM_REG_PC) == (0xD40A if marked else 0xD404)
                and bool(word(cpu, 0xE000ED0C)) == marked, "second-stage state write")
        return marked

    resume = False
    reply = 0
    for selector in (0, 7):
        for phase in (1, 2, 3):
            trial(selector, phase, 127)
        for value in (126, 127, 128):
            trial(selector, 0, value)
    hits = [x for x in range(256) if trial(0, 0, x)]
    return {"start": "0xf8a8", "simulated_transfer": "0xc4d6",
            "counter_vector": 128, "counter_address": hex(timer), "selectors": [0, 7], "first_count_switches": [302, 102],
            "optional_count_switch": 301, "optional_timeout_still_calls_second": True,
            "reply_cases_selector_zero": 256, "replies_writing_skip_marker": hits,
            "limits": "Synthetic ports, vector call schedule and completed transfer. No reset or retention modeled."}



def counters(image):
    """Pair four setup routines with their vector targets and counter pairs."""
    from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_PC

    cpu = machine(image)
    cpu.mem_map(0x403C4000, 4096)
    rows = []
    for i, (setup, slot, period) in enumerate(((0x100C0, 122, 625), (0x10248, 128, 62500),
                                              (0x102A2, 129, 6250), (0x102FC, 130, 62500))):
        irq = slot - 16
        base = 0x403C4100 + 256 * (slot - 122)
        cpu.reg_write(UC_ARM_REG_LR, 0x30001)
        cpu.emu_start(setup | 1, 0x30000, count=500)
        require(cpu.reg_read(UC_ARM_REG_PC) == 0x30000, "timer setup return")
        require([word(cpu, base + off) for off in (0, 4, 12, 32, 36)] ==
                [128, 5, 10, period, period], "timer settings")
        require(cpu.mem_read(0xE000E400 + irq, 1)[0] == 192
                and word(cpu, 0xE000E100 + 4 * (irq // 32)) == 1 << (irq % 32), "vector setup")
        handler = u32(image, 0x8000 + 4 * slot)
        for seed in (0, 0xFFFFFFFF, 77):
            values = [seed] * 8
            cpu.mem_write(RAM + 0xDE4, pack("<8I", *values))
            cpu.reg_write(UC_ARM_REG_LR, 0x30001)
            cpu.emu_start(handler, 0x30000, count=50)
            values[i] = (seed + 1) & 0xFFFFFFFF
            values[i + 4] = (seed - 1) & 0xFFFFFFFF
            require(cpu.reg_read(UC_ARM_REG_PC) == 0x30000 and
                    cpu.mem_read(RAM + 0xDE4, 32) == pack("<8I", *values), "counter isolation")
        rows.append([slot, hex(handler & ~1), period, hex(RAM + 0xDE4 + 4 * i),
                     hex(RAM + 0xDF4 + 4 * i)])
    return {"columns": ["slot", "handler", "setting", "increasing", "decreasing"],
            "rows": rows, "seeds_per_vector": 3}


def verify(decoded):
    image = record(decoded, SRIC, b"SRIC", 9, 122880,
                   "e4c86ba271cd2135c12845bb308514326cc92ff440bca870b1a4442c947364c1")
    return {"boot": boots(image), "counters": counters(image), "handshake": handshake(image)}

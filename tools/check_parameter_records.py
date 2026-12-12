"""Trace K-3 III 2.20 DRAMPARA and FDRVPARA in RAM.

The ARM side assembles the boot header and logical volume extents. A separate
Thumb replay consumes that header. Status reads are synthetic. Execution stops
before disk operations. This is neither a camera boot nor a DRAM timing test.
"""
from hashlib import sha256
from struct import Struct, pack, unpack_from

IMAGE = "7ff301d585ef7adcd620a15575faa39b4227cc5a27eaa8d754efe50f667a30f9"
RECORD = Struct("<8sHHI")
SWITCH = 0x52FF2A24
VOLUMES = 0x52FF2364
START, COUNT = 0x53298148, 0x532981EC
HEADER = 0x48000000


def require(condition, message):
    if not condition:
        raise ValueError(message)


def record(data, offset, name, kind, size, slot=65535):
    actual = RECORD.unpack_from(data, offset)
    require(actual == (name.ljust(8, b"\0"), kind, slot, size), "record header")
    return data[offset+16:offset+16+size]


def _arm(decoded, dram, drives):
    import k3iii_tuning_emulator as fw

    rtos = decoded[fw.RTOS_OFFSET:fw.RTOS_OFFSET + fw.RTOS_SIZE]
    require(sha256(rtos).hexdigest() == fw.RTOS_SHA256, "RTOS")
    e = fw.Emulator(rtos)
    context, params, metadata = [e.alloc(0x100) for _ in range(3)]
    e.w32(context + 0x50, params)
    e.w32(context + 0x4C, metadata)
    e.stubs.update({0x52FF375C: 0, 0x530FCED4: 0, 0x52FF5304: 0,
                    0x52F50F6C: 0, 0x52F51028: 0, 0x52F5107C: 0})

    def halt(em):
        em.u.reg_write(em._reg.UC_ARM_REG_PC, fw.STOP)

    def enter(offset, nbytes):
        address = e.alloc(nbytes)
        e.u.mem_write(address, decoded[offset:offset+nbytes])

        def dispatch(em):
            for reg, val in ((4, nbytes), (5, address), (6, context), (9, 1), (10, 0)):
                em.u.reg_write(getattr(em._reg, f"UC_ARM_REG_R{reg}"), val)

        # Start at the switch for the first record only. Its own loop
        # advances the input cursor and supplies the next record.
        def once(em):
            del em.watch[SWITCH]
            dispatch(em)

        e.watch[SWITCH] = once
        e.call(SWITCH, limit=10000)
        return address

    e.watch[0x52FF2AE0] = halt
    block = enter(0, 0x294)  # BOOTPARA followed by DRAMPARA
    require(e.r32(context + 0x3C) == block + 16 and
            e.r32(context + 0x38) == block + 0x68, "boot parameter pointers")
    header, copies = [], []

    def on_copy(em):
        copies.append((em.reg("r0"), em.reg("r1"), em.reg("r2")))

    e.watch[0x52FF2174] = on_copy

    def capture(em):
        require(em.reg("r2") == 632, "header length")
        require(copies == [(em.reg("r3") + 0x4C, block + 0x68, 556)], "copy arguments")
        header.append(em.read(em.reg("r3"), 632))
        halt(em)

    e.watch[0x52FF2188] = capture
    e.call(0x52FF20D0, context, limit=10000)
    require(len(header) == 1 and header[0][0x4C:] == dram, "DRAMPARA copy")

    # FDRVPARA is consumed at the following RES branch. Stop at the
    # end of the parameter loop. No volume or file operations run.
    logs = []

    def log(em):
        fmt, arg = em.r32(em.reg("sp")), em.r32(em.reg("sp")+4)
        if fmt in (0x53911868, 0x5391181C, 0x53911834):
            logs.append((em.read(fmt, 48).split(b"\0")[0].strip(), arg))
        return 0

    e.stubs[0x530FCED4] = log
    e.watch[0x52FF24C8] = halt
    e.watch[VOLUMES] = lambda em: require(em.reg("r0") == context, "volume context")
    section = enter(0x466C004, 0x44)  # descriptor, 36 bytes, RES header
    require(e.r32(context + 0x44) == section + 16, "FDRVPARA pointer")
    letters = e.read(0x53CB16F0, 16)
    require(letters[1::2] == bytes(8) and letters[::2] == b"JABEFGHR", "drive order")

    def compare(words):
        first, *lengths = words
        rows, expected = [], []
        for i, count in enumerate(lengths):
            name = 0x53CB16F0 + 2*i
            start = e.call(START, params, name, limit=100)
            n = e.call(COUNT, params, name, limit=100)
            require(start == e.r32(params + 8 + 4*i) == first and
                    n == e.r32(params + 40 + 4*i) == count, "volume extent")
            rows.append({"drive": chr(letters[2*i]), "start_sector": start, "sectors": n})
            expected.extend([(b"update resource drive param = %s", name),
                             (b"start sector = %d", start), (b"sector count = %d", n)])
            first += count
        require(logs == expected, "original sector labels and arguments")
        logs.clear()
        return rows

    rows = compare(unpack_from("<9I", drives))
    # Distinct artificial values distinguish base, length and cumulative offsets.
    probe = [37, 2, 3, 5, 7, 11, 13, 17, 19]
    mock = e.alloc(36)
    e.u.mem_write(mock, pack("<9I", *probe))
    e.w32(context + 0x44, mock)
    e.call(VOLUMES, context, limit=2000)
    compare(probe)
    require(not e.asserts and not e.bad_access, "ARM replay")
    return header[0], rows


def _m0(blob, header):
    from unicorn import (
        UC_ARCH_ARM,
        UC_HOOK_CODE,
        UC_HOOK_MEM_READ,
        UC_HOOK_MEM_WRITE,
        UC_MODE_THUMB,
        Uc,
    )
    from unicorn.arm_const import (
        UC_ARM_REG_LR,
        UC_ARM_REG_PC,
        UC_ARM_REG_R0,
        UC_ARM_REG_R1,
        UC_ARM_REG_R2,
        UC_ARM_REG_SP,
    )
    u = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    for start, size in ((0x3FFE0000, 0x20000), (0x10000000, 0x10000),
                        (0x58820000, 0x40000), (0x4D020000, 0x2000), (HEADER, 0x1000)):
        u.mem_map(start, size)
    u.mem_write(0x3FFE0300, blob)
    u.mem_write(HEADER, header)
    u.reg_write(UC_ARM_REG_SP, 0x1000D000)
    # Use the same successful status model as verify_m0_memory.py, with
    # the actual channel words from the ARM-built header instead of seeds.
    for ch in (0, 1):
        p = 0x58 + ch * 0x110 + 0x30
        u.mem_write(0x58830870 + ch * 0x20000, header[p:p+4])
    calls, phases, reads, writes = [], [], [], []

    def hook(uc, pc, size, data):
        if pc in (0x3FFE6F64, 0x3FFF036C):  # storage selection and logging
            uc.reg_write(UC_ARM_REG_R0, 0)
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
            return
        if pc in (0x3FFE3808, 0x3FFE3910, 0x3FFE360C):
            calls.append((pc, uc.reg_read(UC_ARM_REG_R0), uc.reg_read(UC_ARM_REG_R1)))
        if pc in (0x3FFE3616, 0x3FFE362C, 0x3FFE3642, 0x3FFE3658, 0x3FFE366E):
            phases.append(uc.reg_read(UC_ARM_REG_R2))
        if pc in (0x3FFE361A, 0x3FFE3620, 0x3FFE3632, 0x3FFE3638, 0x3FFE3648,
                  0x3FFE364E, 0x3FFE365E, 0x3FFE3664, 0x3FFE3674, 0x3FFE367A):
            target = calls[-1][1]
            require(target in (0x58820000, 0x58840000), "phase target")
            uc.mem_write(target + 0x8C08, pack("<I", 16*((len(phases)-1) % 5)))

    def on_read(uc, access, addr, size, value, data):
        # Exclude the early byte copy. Only count configuration word reads.
        pc = uc.reg_read(UC_ARM_REG_PC)
        if 0x3FFE3808 <= pc < 0x3FFE47DE:
            require(size == 4, "expected whole parameter words")
            reads.append(addr - HEADER - 0x4C)

    def on_write(uc, access, addr, size, value, data):
        if 0x58820000 <= addr < 0x58860000 or 0x4D020000 <= addr < 0x4D022000:
            writes.append((addr, size, value))

    u.hook_add(UC_HOOK_CODE, hook)
    u.hook_add(UC_HOOK_MEM_READ, on_read, begin=HEADER + 0x4C, end=HEADER + 0x277)
    u.hook_add(UC_HOOK_MEM_WRITE, on_write)
    u.emu_start(0x3FFE4835, 0x3FFE4870, count=50000)
    require(u.reg_read(UC_ARM_REG_PC) == 0x3FFE4870, "M0 setup completion")
    require(u.mem_read(0x3FFF7104, 544) == header[0x58:], "channel copy")
    require(len(calls) == 6 and phases == [1, 17, 33, 49, 65]*2, "channel phases")
    for ch in (0, 1):
        base = 0x58820000 + ch*0x20000
        arg = HEADER + 0x58 + ch*0x110
        scatter, setup, phase = calls[ch*3:ch*3+3]
        require(scatter == (0x3FFE3808, base+0x10000, arg) and
                setup == (0x3FFE3910, ch, arg) and phase[:2] == (0x3FFE360C, base),
                "channel arguments")
    require(set(reads) == set(range(0, 556, 4)), "parameter word coverage")
    require(reads[:3] == [8, 0, 4] and len(writes) == 213, "clock and register sequence")
    for i, off in enumerate(reads[:3]):
        require(writes[i] == ((0x4D021048, 0x4D021030, 0x4D021030)[i], 4,
                              unpack_from("<I", header, 0x4C + off)[0]), "clock value")
    return {"m0_start": "0x3ffe4834", "clock": "0x3ffe4798", "wrapper": "0x3ffe4754",
            "clock_source_offsets": reads[:3], "distinct_config_words_read": len(set(reads)),
            "header_channel_offsets": [0x58, 0x168], "phases_per_channel": len(phases)//2,
            "modeled_register_stores": len(writes)}


def verify(decoded: bytes) -> dict:
    require(sha256(decoded).hexdigest() == IMAGE, "expected decoded K-3 III 2.20")
    record(decoded, 0, b"BOOTPARA", 5, 72)
    m0 = record(decoded, 0x4A8, b"M0", 3, 92164, slot=0)
    dram = record(decoded, 0x58, b"DRAMPARA", 1, 556)
    part = record(decoded, 0x294, b"PARTPARA", 2, 516)
    drives = record(decoded, 0x466C004, b"FDRVPARA", 8, 36)
    require(RECORD.unpack_from(decoded, 0x466C038) ==
            (b"RES".ljust(8, b"\0"), 6, 65535, 36), "following record")
    header, extents = _arm(decoded, dram, drives)
    observed = _m0(m0, header)
    ch0, ch1 = (unpack_from("<68I", dram, 12+i*272) for i in (0, 1))
    changed = [i for i in range(68) if ch0[i] != ch1[i]]
    require(len(changed) == 13, "channel difference count")
    start = unpack_from("<I", part)[0]
    capacities = [unpack_from("<I", part, 4+i*16)[0] for i in range(32)]
    require(all(c % 512 == 0 for c in capacities), "sector size consistency")
    boundary = start + sum(capacities)//512
    require(boundary == extents[0]["sectors"] == extents[1]["start_sector"], "J/A boundary")
    return {
        "DRAMPARA": {"payload_offset": "0x68", "bytes": len(dram),
                     "boot_header_bytes": len(header), "header_offset": "0x4c",
                     "copy_call": "0x52ff2174", "prefix_bytes": 12,
                     "channel_bytes_each": 272, "different_word_indices_zero_based": changed,
                     **observed},
        "FDRVPARA": {"payload_offset": "0x466c014", "bytes": len(drives),
                     "kind8_pointer_store": "0x52ff2a68", "consumer": hex(VOLUMES),
                     "start_getter": hex(START), "count_getter": hex(COUNT),
                     "sector_bytes_for_comparison": 512, "volumes": extents,
                     "end_sector_exclusive": extents[-1]["start_sector"] + extents[-1]["sectors"],
                     "partpara_start_sector": start, "partpara_total_capacity_bytes": sum(capacities),
                     "partpara_end_sector_exclusive": boundary,
                     "nonzero_base_distinct_lengths_control": True},
        "scope": "RTOS record dispatch, boot header copy, volume arithmetic and getters. "
                 "M0 setup with modeled header handoff, RAM registers and success responses. "
                 "Independent runs, synthetic service state, unrelated header fields not validated. "
                 "No physical storage, DRAM training, timing, drive use or device capacity measured."
    }

"""Map the 13 differing K-3 III DRAMPARA channel words to M0 stores.

The original M0 setup runs on synthetic RAM and register pages. Status reads
are supplied as in check_parameter_records; this is not DRAM training and does
not assign vendor register names or timing units.
"""
from hashlib import sha256
from struct import pack, unpack_from

from check_parameter_records import IMAGE, _arm, record, require

HEADER = 0x48000000
M0_START, M0_STOP = 0x3FFE4835, 0x3FFE4870
CHANNEL_BASES = (0x58820000, 0x58840000)
CHANGED = (12, 13, 14, 15, 16, 18, 19, 20, 29, 30, 31, 32, 67)


def trace(blob, header):
    from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_HOOK_MEM_WRITE, UC_MODE_THUMB, Uc
    from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_R1
    from unicorn.arm_const import UC_ARM_REG_R2, UC_ARM_REG_SP

    header = bytes(header)
    core = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    for start, size in ((0x3FFE0000, 0x20000), (0x10000000, 0x10000),
                        (0x58820000, 0x40000), (0x4D020000, 0x2000),
                        (HEADER, 0x1000)):
        core.mem_map(start, size)
    core.mem_write(0x3FFE0300, blob)
    core.mem_write(HEADER, header)
    core.reg_write(UC_ARM_REG_SP, 0x1000D000)
    for channel in (0, 1):
        source = 0x58 + channel * 0x110 + 0x30
        core.mem_write(0x58830870 + channel * 0x20000, header[source:source + 4])

    calls, phases, writes = [], [], []

    def code_hook(em, pc, size, user):
        if pc in (0x3FFE6F64, 0x3FFF036C):
            em.reg_write(UC_ARM_REG_R0, 0)
            em.reg_write(UC_ARM_REG_PC, em.reg_read(UC_ARM_REG_LR))
            return
        if pc in (0x3FFE3808, 0x3FFE3910, 0x3FFE360C):
            calls.append((pc, em.reg_read(UC_ARM_REG_R0), em.reg_read(UC_ARM_REG_R1)))
        if pc in (0x3FFE3616, 0x3FFE362C, 0x3FFE3642, 0x3FFE3658, 0x3FFE366E):
            phases.append(em.reg_read(UC_ARM_REG_R2))
        if pc in (0x3FFE361A, 0x3FFE3620, 0x3FFE3632, 0x3FFE3638, 0x3FFE3648,
                  0x3FFE364E, 0x3FFE365E, 0x3FFE3664, 0x3FFE3674, 0x3FFE367A):
            target = calls[-1][1]
            em.mem_write(target + 0x8C08, pack("<I", 16 * ((len(phases) - 1) % 5)))

    def write_hook(em, access, address, size, value, user):
        if (0x58820000 <= address < 0x58860000 or
                0x4D020000 <= address < 0x4D022000):
            writes.append((em.reg_read(UC_ARM_REG_PC), address, size, value))

    core.hook_add(UC_HOOK_CODE, code_hook)
    core.hook_add(UC_HOOK_MEM_WRITE, write_hook)
    core.emu_start(M0_START, M0_STOP, count=50000)
    require(core.reg_read(UC_ARM_REG_PC) == M0_STOP, "M0 setup completion")
    require(len(calls) == 6 and phases == [1, 17, 33, 49, 65] * 2, "setup phases")
    require(len(writes) == 213, "stable register write count")
    return writes


def changed_stores(baseline, probe):
    require(len(baseline) == len(probe), "write trace length")
    result = []
    for before, after in zip(baseline, probe):
        if before != after:
            require(before[:3] == after[:3], "write control flow or target changed")
            result.append((before, after))
    return result


def verify(decoded: bytes) -> dict:
    require(sha256(decoded).hexdigest() == IMAGE, "decoded image SHA-256")
    m0 = record(decoded, 0x4A8, b"M0", 3, 92164, slot=0)
    dram = record(decoded, 0x58, b"DRAMPARA", 1, 556)
    drives = record(decoded, 0x466C004, b"FDRVPARA", 8, 36)
    header, _ = _arm(decoded, dram, drives)
    baseline = trace(m0, header)
    words = (unpack_from("<68I", dram, 12), unpack_from("<68I", dram, 284))
    changed = tuple(i for i, pair in enumerate(zip(*words)) if pair[0] != pair[1])
    require(changed == CHANGED, "channel difference indices")

    all_rows, probes = [], {}
    all_marker_cases = 0
    for channel in (0, 1):
        for index in range(68):
            expected_count = 9 if index == 67 else 1
            source = 0x58 + channel * 0x110 + 4 * index
            marker = 0x5A5A0000 | index
            synthetic = bytearray(header)
            synthetic[source:source + 4] = pack("<I", marker)
            marked = changed_stores(baseline, trace(m0, synthetic))
            require(len(marked) == expected_count and
                    all(after[3] == marker for before, after in marked),
                    "all-word independent marker probe")
            probes[channel, index] = marked
            all_marker_cases += 1
            offsets = [before[1] - CHANNEL_BASES[channel] for before, after in marked]
            pcs = [before[0] for before, after in marked]
            if channel == 0:
                all_rows.append({"register_offsets": [hex(x) for x in offsets],
                                 "writer_pcs": [hex(x) for x in pcs]})
            else:
                require(all_rows[index]["register_offsets"] == [hex(x) for x in offsets] and
                        all_rows[index]["writer_pcs"] == [hex(x) for x in pcs],
                        "all-word channel symmetry")

    rows = []
    actual_cases = synthetic_cases = 0
    for channel in (0, 1):
        other = 1 - channel
        for position, index in enumerate(changed):
            expected_count = 9 if index == 67 else 1
            source = 0x58 + channel * 0x110 + 4 * index

            swapped = bytearray(header)
            swapped[source:source + 4] = pack("<I", words[other][index])
            actual = changed_stores(baseline, trace(m0, swapped))
            require(len(actual) == expected_count and
                    all(after[3] == words[other][index] for before, after in actual),
                    "actual channel-word swap")
            actual_cases += 1

            marked = probes[channel, index]
            require([before[:3] for before, after in marked] ==
                    [before[:3] for before, after in actual],
                    "independent marker probe")
            synthetic_cases += 1

            offsets = [before[1] - CHANNEL_BASES[channel] for before, after in actual]
            pcs = [before[0] for before, after in actual]
            if channel == 0:
                rows.append({
                    "word_index": index,
                    "payload_offsets": [hex(12 + 4 * index), hex(284 + 4 * index)],
                    "values": [hex(words[0][index]), hex(words[1][index])],
                    "register_offsets": [hex(x) for x in offsets],
                    "writer_pcs": [hex(x) for x in pcs],
                    "stores_per_channel": expected_count,
                })
            else:
                row = rows[position]
                require(row["register_offsets"] == [hex(x) for x in offsets] and
                        row["writer_pcs"] == [hex(x) for x in pcs], "channel symmetry")

    require(sum(row["stores_per_channel"] for row in rows) == 21, "changed stores per channel")
    return {
        "channel_bases": [hex(x) for x in CHANNEL_BASES],
        "channel_base_delta": hex(CHANNEL_BASES[1] - CHANNEL_BASES[0]),
        "words_per_channel": 68,
        "different_words": len(changed),
        "different_word_indices_zero_based": list(changed),
        "baseline_register_stores": len(baseline),
        "mapped_words_per_channel": len(all_rows),
        "mapped_register_stores_per_channel": sum(len(row["register_offsets"])
                                                   for row in all_rows),
        "all_word_marker_cases": all_marker_cases,
        "all_word_register_offsets": [row["register_offsets"] for row in all_rows],
        "all_word_writer_pcs": [row["writer_pcs"] for row in all_rows],
        "changed_register_stores_per_channel": 21,
        "actual_swap_cases": actual_cases,
        "synthetic_marker_cases": synthetic_cases,
        "rows": rows,
        "scope": "Original M0 setup with the ARM-built header, synthetic RAM registers and success "
                 "responses. All 68 words per channel received independent markers; the 13 channel "
                 "differences were also swapped one at a time. Register names, bit meanings, physical "
                 "timing and live DRAM training remain unverified.",
    }

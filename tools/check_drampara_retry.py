"""Trace the K-3 III DRAMPARA words replaced after M0 setup failures.

The original parameter scatter and channel setup execute against RAM-backed
register pages.  Only the five-phase hardware helper result is substituted.
No register names or physical DDR training meanings are assigned.
"""
from hashlib import sha256
from struct import pack, unpack_from

from check_parameter_records import IMAGE, record, require

M0_BASE = 0x3FFE0300
PARAM = 0x10001000
STOP = 0x1000F000
CHANNEL_BASES = (0x58820000, 0x58840000)
TUNING_OFFSETS = (0x100E4, 0x100E8, 0x100EC, 0x100F0)
SOURCE_WORDS = (29, 30, 31, 32)
FAIL = 0xFFFFFFFF


def static_retry_literals(blob, expected):
    from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
    from capstone.arm import ARM_OP_MEM, ARM_REG_PC

    decoder = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    decoder.detail = True
    found = []
    for start, stop in ((0x3FFE3BE6, 0x3FFE3C64), (0x3FFE3DEC, 0x3FFE3F06)):
        data = blob[start - M0_BASE:stop - M0_BASE]
        instructions = list(decoder.disasm(data, start))
        require(sum(item.size for item in instructions) == len(data), "retry disassembly")
        for item in instructions:
            if (item.mnemonic != "ldr" or len(item.operands) < 2 or
                    item.operands[1].type != ARM_OP_MEM or
                    item.operands[1].mem.base != ARM_REG_PC):
                continue
            address = ((item.address + 4) & ~3) + item.operands[1].mem.disp
            value = unpack_from("<I", blob, address - M0_BASE)[0]
            if value in expected:
                found.append((item.address, address, value))
    require(len(found) == 26 and {row[2] for row in found} == expected,
            "static retry literal audit")
    return found


def mode_source(blob):
    from unicorn import UC_ARCH_ARM, UC_HOOK_MEM_READ, UC_MODE_THUMB, Uc
    from unicorn.arm_const import UC_ARM_REG_PC, UC_ARM_REG_SP

    source = 0x4DFF4000
    cases = (0, 1, 2, 3, 4, 5, 8, 9, 0x3F, 0x40, 0x30000000,
             0x3000003F, 0xA0000003, 0xFFFFFFFF)
    rows = []
    for value in cases:
        core = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        core.mem_map(0x3FFE0000, 0x20000)
        core.mem_map(0x10000000, 0x10000)
        core.mem_map(0x4DFF0000, 0x10000)
        core.mem_write(M0_BASE, blob)
        core.mem_write(source, pack("<I", value))
        core.reg_write(UC_ARM_REG_SP, 0x1000D000)
        reads = []

        def read_hook(em, access, address, size, data, user):
            if address == source:
                reads.append((em.reg_read(UC_ARM_REG_PC), size))

        core.hook_add(UC_HOOK_MEM_READ, read_hook)
        core.emu_start(0x3FFE4975, 0x3FFE498E, count=100)
        require(core.reg_read(UC_ARM_REG_PC) == 0x3FFE498E, "mode source completion")
        require(reads == [(0x3FFE497E, 4), (0x3FFE4986, 4)], "mode source reads")
        low = unpack_from("<I", core.mem_read(0x3FFF7100, 4))[0]
        high = unpack_from("<I", core.mem_read(0x3FFF7454, 4))[0]
        require(low == (value & 0x3F) and high == (value >> 28),
                "mode source projection")
        rows.append({"input": hex(value), "low_six_bits": low, "retry_mode": high})
    return {
        "function": "0x3ffe4974",
        "source_register": hex(source),
        "source_read_pcs": ["0x3ffe497e", "0x3ffe4986"],
        "retry_mode_destination": "0x3fff7454",
        "retry_mode_source_bits": "31:28",
        "low_six_bits_destination": "0x3fff7100",
        "cases": rows,
    }


def trial(blob, parameter, channel, mode, results):
    from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_THUMB, Uc
    from unicorn.arm_const import (UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0,
                                   UC_ARM_REG_R1, UC_ARM_REG_SP)

    parameter = bytes(parameter)
    core = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    for start, size in ((0x3FFE0000, 0x20000), (0x10000000, 0x10000),
                        (0x58820000, 0x40000)):
        core.mem_map(start, size)
    core.mem_write(M0_BASE, blob)
    core.mem_write(PARAM, parameter)
    base = CHANNEL_BASES[channel]
    core.mem_write(0x3FFF7454, pack("<I", mode))
    core.mem_write(base + 0x10870, parameter[48:52])
    core.reg_write(UC_ARM_REG_SP, 0x1000D000)

    calls = []

    def words():
        return list(unpack_from("<4I", core.mem_read(base + TUNING_OFFSETS[0], 16)))

    def code_hook(em, pc, size, user):
        if pc != 0x3FFE360C:
            return
        require(len(calls) < len(results), "unexpected five-phase helper call")
        require(em.reg_read(UC_ARM_REG_R0) == base, "five-phase helper target")
        calls.append(words())
        em.reg_write(UC_ARM_REG_R0, results[len(calls) - 1])
        em.reg_write(UC_ARM_REG_PC, em.reg_read(UC_ARM_REG_LR))

    core.hook_add(UC_HOOK_CODE, code_hook)

    # Execute the genuine 41-word scatter first, so the first helper snapshot
    # contains DRAMPARA words 29..32 rather than an artificial register seed.
    core.reg_write(UC_ARM_REG_LR, STOP | 1)
    core.reg_write(UC_ARM_REG_R0, base + 0x10000)
    core.reg_write(UC_ARM_REG_R1, PARAM)
    core.emu_start(0x3FFE3809, STOP, count=50000)
    require(core.reg_read(UC_ARM_REG_PC) == STOP, "parameter scatter completion")

    core.reg_write(UC_ARM_REG_LR, STOP | 1)
    core.reg_write(UC_ARM_REG_R0, channel)
    core.reg_write(UC_ARM_REG_R1, PARAM)
    core.emu_start(0x3FFE3911, STOP, count=50000)
    require(core.reg_read(UC_ARM_REG_PC) == STOP, "channel setup completion")
    require(len(calls) == len(results), "five-phase helper call count")
    return core.reg_read(UC_ARM_REG_R0), calls


def verify(decoded: bytes) -> dict:
    require(sha256(decoded).hexdigest() == IMAGE, "decoded image SHA-256")
    m0 = record(decoded, 0x4A8, b"M0", 3, 92164, slot=0)
    dram = record(decoded, 0x58, b"DRAMPARA", 1, 556)

    rows = []
    cases = 0
    for channel in (0, 1):
        start = 12 + channel * 272
        parameter = dram[start:start + 272]
        original = list(unpack_from("<4I", parameter, SOURCE_WORDS[0] * 4))
        mode_rows = {}
        for mode in (0, 3):
            immediate, snapshots = trial(m0, parameter, channel, mode, (0,))
            require(immediate == 0 and snapshots == [original], "immediate success")
            cases += 1

            recovered, snapshots = trial(m0, parameter, channel, mode, (FAIL, 0))
            require(recovered == 0 and snapshots[0] == original and len(snapshots) == 2,
                    "first retry recovery")
            first = snapshots[1]
            cases += 1

            discarded, snapshots = trial(m0, parameter, channel, mode, (FAIL, FAIL, 0))
            require(discarded == FAIL and snapshots[:2] == [original, first] and
                    len(snapshots) == 3, "third result discarded")
            second = snapshots[2]
            cases += 1

            failed, failed_snapshots = trial(m0, parameter, channel, mode,
                                             (FAIL, FAIL, FAIL))
            require(failed == FAIL and failed_snapshots == snapshots,
                    "third failure control")
            cases += 1
            mode_rows[str(mode)] = {"first_retry": [hex(x) for x in first],
                                    "second_retry": [hex(x) for x in second]}

            marked = bytearray(parameter)
            markers = [0x5A5A001D + i for i in range(4)]
            for index, value in zip(SOURCE_WORDS, markers):
                marked[index * 4:index * 4 + 4] = pack("<I", value)
            marker_return, marker_snapshots = trial(m0, marked, channel, mode, (FAIL, 0))
            require(marker_return == 0 and marker_snapshots == [markers, first],
                    "source marker replacement")
            cases += 1

        for mode in (1, 2, 4):
            control, snapshots = trial(m0, parameter, channel, mode, (FAIL, 0))
            require(control == 0 and snapshots[0] == original and
                    snapshots[1] == [int(x, 16) for x in mode_rows["0"]["first_retry"]],
                    "non-three mode control")
            cases += 1

        rows.append({"channel": channel, "base": hex(CHANNEL_BASES[channel]),
                     "original_words_29_to_32": [hex(x) for x in original],
                     "mode_not_3": mode_rows["0"], "mode_3": mode_rows["3"]})

    expected = {int(value, 16) for row in rows
                for mode in ("mode_not_3", "mode_3")
                for attempt in ("first_retry", "second_retry")
                for value in row[mode][attempt]}
    literals = static_retry_literals(m0, expected)
    source = mode_source(m0)
    return {
        "source_word_indices_zero_based": list(SOURCE_WORDS),
        "register_offsets": [hex(x) for x in TUNING_OFFSETS],
        "channels": rows,
        "non_three_mode_controls": [0, 1, 2, 4],
        "original_code_cases": cases,
        "static_literal_loads": len(literals),
        "static_literal_unique_values": [hex(x) for x in sorted(expected)],
        "retry_mode_source": source,
        "first_retry_success_return": "0x0",
        "third_call_success_return": "0xffffffff",
        "third_call_failure_return": "0xffffffff",
        "third_result_discarded": True,
        "scope": "Original 41-word scatter and channel setup with actual DRAMPARA values and "
                 "independent source markers. Only five-phase helper returns are substituted. "
                 "Register names, phase meanings, hardware responses and live DDR training remain "
                 "unverified.",
    }

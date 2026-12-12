"""Audit which boot-header bytes the updater, M0 and BOOT actually use.

Original ARM/Thumb code executes with synthetic RAM and modeled hardware
boundaries.  No storage, reset, Boot ROM or camera is executed.
"""
import argparse
import json
from collections import Counter
from hashlib import sha256
from pathlib import Path
from struct import pack

from check_parameter_records import IMAGE, _arm, record, require

HEADER_BYTES = 0x278
HEADER = 0x48000000
BOOT_BASE = 0x50B00000
MEDIA = 0x18004000
HANDOFF = 0x50B70020
TABLE = 0x50B70100

HEADER_BUILDER = 0x52FF20D0
IMAGE_WRITER = 0x52FF21C8
M0_START = 0x3FFE4834
M0_STOP = 0x3FFE4896
BOOT_START = 0x50B00BAC
BOOT_STOP = 0x50B00C64


def _ranges(values):
    rows = []
    for value in sorted(values):
        if not rows or value != rows[-1][1]:
            rows.append([value, value + 1])
        else:
            rows[-1][1] += 1
    return [[hex(start), hex(stop)] for start, stop in rows]


def _load(decoded):
    import k3iii_tuning_emulator as fw

    require(sha256(decoded).hexdigest() == IMAGE, "decoded image SHA-256")
    bootpara = record(decoded, 0, b"BOOTPARA", 5, 72)
    drampara = record(decoded, 0x58, b"DRAMPARA", 1, 556)
    m0 = record(decoded, 0x4A8, b"M0", 3, 92164, slot=0)
    boot = record(decoded, 0x16CBC, b"BOOT", 4, 21696, slot=0)
    drives = record(decoded, 0x466C004, b"FDRVPARA", 8, 36)
    rtos = decoded[fw.RTOS_OFFSET:fw.RTOS_OFFSET + fw.RTOS_SIZE]
    require(sha256(rtos).hexdigest() == fw.RTOS_SHA256, "RTOS SHA-256")
    header, _ = _arm(decoded, drampara, drives)
    require(len(header) == HEADER_BYTES, "generated header size")
    return fw, rtos, m0, boot, bootpara, drampara, header


def _updater_reads(fw, rtos, bootpara, drampara):
    from unicorn import UC_HOOK_MEM_READ

    def build(parameter_bytes):
        e = fw.Emulator(rtos)
        context, metadata, source, parameters = [
            e.alloc(n) for n in (0x100, 0x100, 556, 0x80)]
        e.u.mem_write(parameters, parameter_bytes)
        e.u.mem_write(source, drampara)
        e.w32(context + 0x3C, parameters)
        e.w32(context + 0x38, source)
        e.w32(context + 0x4C, metadata)
        e.w8(metadata + 0x10, 0)
        reads = []
        outputs = []

        def poison(em):
            outputs.append(em.reg("r0"))
            em.u.mem_write(outputs[-1], b"\xA7" * HEADER_BYTES)

        e.watch[0x52FF210C] = poison

        def on_read(uc, access, address, size, value, data):
            reads.append((e.reg("pc"), address - parameters, size))

        e.u.hook_add(UC_HOOK_MEM_READ, on_read, begin=parameters,
                     end=parameters + len(bootpara) - 1)
        e.stubs[0x530FCED4] = 0

        def location(em):
            return 0 if em.reg("r1") == 0 else 0xFFFF

        def memcpy(em):
            em.u.mem_write(em.reg("r0"), em.read(em.reg("r1"), em.reg("r2")))
            return em.reg("r0")

        e.stubs[0x52FF5304] = location
        e.stubs[0x526AAC80] = memcpy
        e.stubs[0x52FF5AD0] = 1
        require(e.call(HEADER_BUILDER, context, limit=2000) == 1, "header builder return")
        require(len(outputs) == 1, "header allocation capture")
        return e.read(outputs[0], HEADER_BYTES), reads

    baseline, reads = build(bootpara)
    require(baseline[:0x14] == bootpara[:0x14] and
            baseline[0x14:0x40] == b"\xA7" * (0x40 - 0x14) and
            baseline[0x40:0x4C] == pack("<III", 0, 0, 0xFFFF) and
            baseline[0x4C:] == drampara,
            "allocator poison survives unwritten header gap")
    require(reads == [(0x52FF211C, 0x0C, 4), (0x52FF2120, 0x10, 4),
                      (0x52FF2128, 0x00, 4), (0x52FF212C, 0x04, 4),
                      (0x52FF2130, 0x08, 4)], "header builder BOOTPARA reads")

    probe = bytearray(bootpara)
    for index in range(5, 18):
        probe[index * 4:index * 4 + 4] = pack("<I", 0x6B6B0000 | index)
    changed, changed_reads = build(bytes(probe))
    require(changed == baseline and changed_reads == reads, "BOOTPARA tail marker control")

    # The separate M0 image writer consumes only +0xc and +0x10.
    e = fw.Emulator(rtos)
    context, parameters, storage, writer, payload = [e.alloc(0x100) for _ in range(5)]
    e.u.mem_write(parameters, bootpara)
    e.w32(context + 0x3C, parameters)
    e.w32(context + 8, storage)
    e.w32(context + 0x4C, writer)
    e.w32(context + 0x2C, payload)
    image_reads, calls = [], []

    def on_image_read(uc, access, address, size, value, data):
        image_reads.append((e.reg("pc"), address - parameters, size))

    e.u.hook_add(UC_HOOK_MEM_READ, on_image_read, begin=parameters,
                 end=parameters + len(bootpara) - 1)
    e.stubs[0x532974A8] = 4
    e.stubs[0x530FCED4] = 0
    e.stubs[0x52FF5AD0] = lambda em: (
        calls.append(tuple(em.reg(f"r{i}") for i in range(4))), 1)[1]
    require(e.call(IMAGE_WRITER, context, limit=1000) == 1, "image writer return")
    require(image_reads == [(0x52FF21E4, 0x10, 4), (0x52FF221C, 0x0C, 4)],
            "image writer BOOTPARA reads")
    require(calls == [(writer, 4, int.from_bytes(bootpara[12:16], "little"), payload)],
            "image writer arguments")
    return baseline, reads, image_reads


def _m0_reads(m0, header):
    from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_MODE_THUMB, Uc
    from unicorn.arm_const import (UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0,
                                   UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_SP)

    u = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    for start, size in ((0x3FFE0000, 0x20000), (0x10000000, 0x10000),
                        (0x58820000, 0x40000), (0x4D020000, 0x2000),
                        (0x70B70000, 0x20000), (HEADER, 0x1000)):
        u.mem_map(start, size)
    u.mem_write(0x3FFE0300, m0)
    u.mem_write(HEADER, header)
    u.reg_write(UC_ARM_REG_SP, 0x1000D000)
    for channel in (0, 1):
        offset = 0x58 + channel * 0x110 + 0x30
        u.mem_write(0x58830870 + channel * 0x20000, header[offset:offset + 4])
    calls, phases, reads = [], [], []

    def code(uc, pc, size, data):
        if pc in (0x3FFE6F64, 0x3FFF036C):
            uc.reg_write(UC_ARM_REG_R0, 0)
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
            return
        if pc in (0x3FFE3808, 0x3FFE3910, 0x3FFE360C):
            calls.append((pc, uc.reg_read(UC_ARM_REG_R0), uc.reg_read(UC_ARM_REG_R1)))
        if pc in (0x3FFE3616, 0x3FFE362C, 0x3FFE3642, 0x3FFE3658, 0x3FFE366E):
            phases.append(uc.reg_read(UC_ARM_REG_R2))
        if pc in (0x3FFE361A, 0x3FFE3620, 0x3FFE3632, 0x3FFE3638,
                  0x3FFE3648, 0x3FFE364E, 0x3FFE365E, 0x3FFE3664,
                  0x3FFE3674, 0x3FFE367A):
            target = calls[-1][1]
            u.mem_write(target + 0x8C08, pack("<I", 16 * ((len(phases) - 1) % 5)))

    def on_read(uc, access, address, size, value, data):
        reads.append((uc.reg_read(UC_ARM_REG_PC), address - HEADER, size))

    u.hook_add(UC_HOOK_CODE, code)
    u.hook_add(UC_HOOK_MEM_READ, on_read, begin=HEADER, end=HEADER + HEADER_BYTES - 1)
    u.emu_start(M0_START | 1, M0_STOP, count=100000)
    require(u.reg_read(UC_ARM_REG_PC) == M0_STOP, "M0 header path completion")
    covered = {byte for pc, offset, size in reads for byte in range(offset, offset + size)}
    require(covered == set(range(0x40, HEADER_BYTES)), "M0 header byte coverage")
    prefix = Counter((pc, offset, size) for pc, offset, size in reads if offset < 0x58)
    expected = Counter({(0x3FFE4798, 0x54, 4): 1, (0x3FFE47A2, 0x4C, 4): 1,
                        (0x3FFE47C0, 0x50, 4): 1, (0x3FFE4876, 0x40, 4): 1,
                        (0x3FFE487C, 0x44, 4): 1, (0x3FFE4880, 0x48, 4): 1})
    require(prefix == expected, "M0 selector and clock header reads")
    return reads, covered, prefix


def _boot_reads(fw, rtos, boot, header):
    from unicorn import UC_HOOK_MEM_READ

    e = fw.Emulator(rtos)
    e.u.mem_map(BOOT_BASE, 0x10000)
    e.u.mem_write(BOOT_BASE, boot)
    e.u.mem_map(0x18000000, 0x10000)
    e.u.mem_map(0x50B70000, 0x20000)
    media = header + b"\xFF" * (1024 - len(header))
    e.u.mem_write(MEDIA, media)
    reads = []

    def on_read(uc, access, address, size, value, data):
        reads.append((e.reg("pc"), address - MEDIA, size))

    e.u.hook_add(UC_HOOK_MEM_READ, on_read, begin=MEDIA, end=MEDIA + len(media) - 1)

    def execute(start, stop):
        def halt(em):
            em.u.reg_write(em._reg.UC_ARM_REG_PC, fw.STOP)

        e.watch[stop] = halt
        for index in range(13):
            e.u.reg_write(getattr(e._reg, f"UC_ARM_REG_R{index}"), 0)
        e.u.reg_write(e._reg.UC_ARM_REG_R4, MEDIA)
        e.u.reg_write(e._reg.UC_ARM_REG_SP, fw.STACK - 0x2000)
        e.u.reg_write(e._reg.UC_ARM_REG_LR, fw.STOP)
        e.u.reg_write(e._reg.UC_ARM_REG_CPSR, 0x13)
        e.u.emu_start(start, fw.STOP, count=3000)
        del e.watch[stop]
        require(e.reg("pc") == fw.STOP, "BOOT header fragment completion")

    execute(BOOT_START, 0x50B00BC4)
    execute(0x50B00BD4, BOOT_STOP)
    covered = {byte for pc, offset, size in reads for byte in range(offset, offset + size)}
    expected = set(range(0x40, 0x4C)) | set(range(HEADER_BYTES, HEADER_BYTES + 0x68))
    require(covered == expected, "BOOT header and trailer coverage")
    require([e.reg(f"r{i}") for i in range(3)] == [0, 0x87, TABLE],
            "BOOT first table-read arguments")
    require(e.read(HANDOFF, 0x68) == b"\xFF" * 0x68, "BOOT trailer handoff")
    return reads, covered


def verify(decoded: bytes) -> dict:
    fw, rtos, m0, boot, bootpara, drampara, _ = _load(decoded)
    staged, builder_reads, writer_reads = _updater_reads(
        fw, rtos, bootpara, drampara)
    m0_reads, m0_covered, m0_prefix = _m0_reads(m0, staged)
    boot_reads, boot_covered = _boot_reads(fw, rtos, boot, staged)
    require(not (set(range(0x40)) & m0_covered), "M0 excludes header prefix")
    require(not (set(range(0x40)) & boot_covered), "BOOT excludes header prefix")
    return {
        "header_bytes": HEADER_BYTES,
        "updater": {
            "bootpara_read_offsets": [hex(offset) for pc, offset, size in builder_reads],
            "bootpara_read_pcs": [hex(pc) for pc, offset, size in builder_reads],
            "m0_writer_read_offsets": [hex(offset) for pc, offset, size in writer_reads],
            "bootpara_tail_0x14_through_0x47_read": False,
            "tail_marker_changes_header": False,
            "unwritten_header_gap": ["0x14", "0x40"],
            "allocator_poison_survives_gap": True,
        },
        "m0": {
            "start": hex(M0_START),
            "stop": hex(M0_STOP),
            "read_operations": len(m0_reads),
            "unique_bytes_read": len(m0_covered),
            "read_ranges": _ranges(m0_covered),
            "prefix_field_reads": [
                {"pc": hex(pc), "offset": hex(offset), "bytes": size, "count": count}
                for (pc, offset, size), count in sorted(m0_prefix.items())
            ],
            "header_0x0_through_0x3f_read": False,
        },
        "boot": {
            "start": hex(BOOT_START),
            "stop": hex(BOOT_STOP),
            "read_operations": len(boot_reads),
            "unique_bytes_read": len(boot_covered),
            "read_ranges": _ranges(boot_covered),
            "header_0x0_through_0x3f_read": False,
            "first_table_read_arguments": ["0x0", "0x87", hex(TABLE)],
        },
        "consumer_boundary": {
            "projected_bootpara_prefix": ["0x0", "0x14"],
            "post_boot_rom_m0_and_boot_read_prefix": False,
            "boot_rom_facing_is_inference_not_observation": True,
            "first_word_meaning": "unverified",
            "bootpara_tail_other_consumers": "not found in verified updater path",
        },
        "scope": "Original RTOS header builder and M0 writer, original M0 header/clock/DRAM/"
                 "selector path, and original BOOT trailer/selector fragment. Synthetic RAM, "
                 "successful status values and storage boundaries are modeled. This proves the "
                 "observed software read boundary, not Boot ROM semantics, allocator behavior on "
                 "the camera, persistence, reset, physical storage or device boot.",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("decoded", type=Path, help="private verified decoded image")
    parser.add_argument("--compare", type=Path, help="compare with saved JSON")
    args = parser.parse_args()
    result = verify(args.decoded.read_bytes())
    if args.compare:
        require(result == json.loads(args.compare.read_text()), "saved result comparison")
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()

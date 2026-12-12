"""Trace the 104 bytes after the boot header into the RTOS device-info builder.

The updater's original transfer routine, the BOOT copy routine and the RTOS
builder execute.  Allocation and the lowest storage write are modeled.  A host
copy joins the update-time write to the later BOOT read; no device or reset is
executed.
"""
import argparse
import json
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack_from

from check_parameter_records import IMAGE, _arm, record, require

BOOT_BASE = 0x50B00000
BOOT_COPY_START = 0x50B00BAC
BOOT_COPY_STOP = 0x50B00BC4
BOOT_SELECTOR_START = 0x50B00BD4
BOOT_SELECTOR_STOP = 0x50B00C64
BOOT_MEMCPY = 0x50B04400
MEDIA = 0x18004000
HANDOFF = 0x50B70020
TABLE = 0x50B70100

TRANSFER = 0x52FF5708
BLOCK_SIZE = 0x532971DC
BUILDER = 0x53323CE4
DEFAULTS = 0x545653DC
HEADER_BYTES = 0x278
BLOCK_BYTES = 512
TRAILER_BYTES = 0x68


def _load(decoded):
    import k3iii_tuning_emulator as fw

    require(sha256(decoded).hexdigest() == IMAGE, "decoded image SHA-256")
    bootpara = record(decoded, 0, b"BOOTPARA", 5, 72)
    drampara = record(decoded, 0x58, b"DRAMPARA", 1, 556)
    drives = record(decoded, 0x466C004, b"FDRVPARA", 8, 36)
    boot = record(decoded, 0x16CBC, b"BOOT", 4, 21696, slot=0)
    rtos = decoded[fw.RTOS_OFFSET:fw.RTOS_OFFSET + fw.RTOS_SIZE]
    require(sha256(rtos).hexdigest() == fw.RTOS_SHA256, "RTOS SHA-256")
    header, _ = _arm(decoded, drampara, drives)
    require(len(header) == HEADER_BYTES and header[:20] == bootpara[:20],
            "updater boot header")
    return fw, rtos, boot, header


def _emulator(fw, rtos, boot):
    e = fw.Emulator(rtos)
    e.u.mem_map(BOOT_BASE, 0x10000)
    e.u.mem_write(BOOT_BASE, boot)
    e.u.mem_map(0x18000000, 0x10000)
    e.u.mem_map(0x50B70000, 0x20000)
    return e


def _transfer(e, fw, header):
    storage = e.alloc(0x100)
    storage_vtable = e.alloc(0x100)
    writer = e.alloc(0x100)
    allocator = e.alloc(0x100)
    allocator_vtable = e.alloc(0x100)
    payload = e.alloc(len(header))
    e.u.mem_write(payload, header)
    e.w32(storage, storage_vtable)
    e.w32(storage_vtable + 0x4C, BLOCK_SIZE)
    e.w32(writer + 4, allocator)
    e.w32(writer + 8, storage)
    e.w32(allocator, allocator_vtable)
    alloc_fn, free_fn, write_fn = fw.STOP + 0x200, fw.STOP + 0x204, fw.STOP + 0x208
    e.w32(allocator_vtable + 8, alloc_fn)
    e.w32(allocator_vtable + 12, free_fn)
    e.w32(storage_vtable + 0x2C, write_fn)
    allocations, frees, writes = [], [], []

    def allocate(em):
        allocations.append(em.reg("r1"))
        return em.alloc(em.reg("r1"))

    def free(em):
        frees.append(em.reg("r1"))
        return 0

    def memset(em):
        em.u.mem_write(em.reg("r0"), bytes([em.reg("r1") & 0xFF]) * em.reg("r2"))
        return em.reg("r0")

    def memcpy(em):
        em.u.mem_write(em.reg("r0"), em.read(em.reg("r1"), em.reg("r2")))
        return em.reg("r0")

    def lower_write(em):
        blocks = em.reg("r2")
        writes.append((em.reg("r1"), blocks, em.read(em.reg("r3"), blocks * BLOCK_BYTES)))
        return 1

    e.stubs[alloc_fn] = allocate
    e.stubs[free_fn] = free
    e.stubs[0x526AB2A8] = memset
    e.stubs[0x526AAC80] = memcpy
    e.stubs[write_fn] = lower_write
    require(e.call(TRANSFER, writer, 0, len(header), payload, limit=5000) == 1,
            "boot-header transfer return")
    require(len(writes) == 1 and writes[0][:2] == (0, 2), "boot-header transfer geometry")
    media = writes[0][2]
    require(media[:HEADER_BYTES] == header and
            media[HEADER_BYTES:] == b"\xFF" * (2 * BLOCK_BYTES - HEADER_BYTES),
            "boot-header transfer padding")
    require(allocations == [2 * BLOCK_BYTES] and len(frees) == 1,
            "boot-header temporary buffer")
    return media


def _execute(e, fw, start, stop, registers, limit=2000):
    def halt(em):
        em.u.reg_write(em._reg.UC_ARM_REG_PC, fw.STOP)

    e.watch[stop] = halt
    for index in range(13):
        e.u.reg_write(getattr(e._reg, f"UC_ARM_REG_R{index}"), 0)
    for index, value in registers.items():
        e.u.reg_write(getattr(e._reg, f"UC_ARM_REG_R{index}"), value)
    e.u.reg_write(e._reg.UC_ARM_REG_SP, fw.STACK - 0x2000)
    e.u.reg_write(e._reg.UC_ARM_REG_LR, fw.STOP)
    e.u.reg_write(e._reg.UC_ARM_REG_CPSR, 0x13)
    e.u.emu_start(start, fw.STOP, count=limit)
    del e.watch[stop]
    require(e.reg("pc") == fw.STOP, "bounded BOOT fragment")


def _copy_trailer(e, fw, media):
    from unicorn import UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE

    e.u.mem_write(MEDIA, media)
    e.u.mem_write(HANDOFF, b"\xA5" * TRAILER_BYTES)
    reads, writes = [], []

    def on_read(uc, access, address, size, value, data):
        reads.append((address, size))

    def on_write(uc, access, address, size, value, data):
        writes.append((address, size))

    hr = e.u.hook_add(UC_HOOK_MEM_READ, on_read,
                      begin=MEDIA + HEADER_BYTES, end=MEDIA + HEADER_BYTES + TRAILER_BYTES - 1)
    hw = e.u.hook_add(UC_HOOK_MEM_WRITE, on_write,
                      begin=HANDOFF, end=HANDOFF + TRAILER_BYTES - 1)
    _execute(e, fw, BOOT_COPY_START, BOOT_COPY_STOP, {4: MEDIA})
    e.u.hook_del(hr)
    e.u.hook_del(hw)
    expected_reads = [(MEDIA + HEADER_BYTES + offset, 4) for offset in range(0, TRAILER_BYTES, 4)]
    expected_writes = [(HANDOFF + offset, 4) for offset in range(0, TRAILER_BYTES, 4)]
    require(reads == expected_reads and writes == expected_writes, "BOOT trailer copy word trace")
    copied = e.read(HANDOFF, TRAILER_BYTES)
    require(copied == media[HEADER_BYTES:HEADER_BYTES + TRAILER_BYTES],
            "BOOT trailer copy bytes")
    return copied


def _builder(e, trailer):
    output = e.alloc(128)
    e.u.mem_write(HANDOFF, trailer)
    e.u.mem_write(output, b"\xCC" * 128)
    e.call(BUILDER, 0, 0, output, limit=3000)
    result = e.read(output, 128)
    defaults = e.read(DEFAULTS, 36)
    require(result[:36] == defaults, "device-info defaults")
    words = list(unpack_from("<26I", trailer))
    require(unpack_from("<I", result, 0x24)[0] == ((words[0] >> 22) & 31),
            "device-info first trailer field")
    mapping = {
        0x28: 0x04, 0x2C: 0x08, 0x30: 0x0C, 0x34: 0x10, 0x38: 0x14,
        0x3C: 0x18, 0x40: 0x1C, 0x44: 0x20, 0x48: 0x24, 0x4C: 0x28,
        0x50: 0x2C, 0x54: 0x30, 0x58: 0x34, 0x5C: 0x38, 0x60: 0x3C,
        0x64: 0x40, 0x68: 0x44, 0x6C: 0x48, 0x70: 0x4C, 0x74: 0x50,
        0x78: 0x54, 0x7C: 0x5C,
    }
    require(all(result[out:out + 4] == trailer[source:source + 4]
                for out, source in mapping.items()), "device-info trailer projection")
    return result


def _boot_selector(e, fw, media):
    from unicorn import UC_HOOK_MEM_READ

    e.u.mem_write(MEDIA, media)
    reads = []

    def on_read(uc, access, address, size, value, data):
        reads.append((address - MEDIA, size))

    hook = e.u.hook_add(UC_HOOK_MEM_READ, on_read, begin=MEDIA, end=MEDIA + HEADER_BYTES - 1)
    _execute(e, fw, BOOT_SELECTOR_START, BOOT_SELECTOR_STOP, {4: MEDIA})
    e.u.hook_del(hook)
    require(reads == [(0x40, 4), (0x44, 4), (0x48, 4)], "BOOT selector header reads")
    args = [e.reg(f"r{i}") for i in range(3)]
    require(args == [0, 0x87, TABLE], "BOOT first table-read arguments")
    mutated = bytearray(media)
    mutated[:0x40] = bytes((index * 29 + 7) & 0xFF for index in range(0x40))
    e.u.mem_write(MEDIA, bytes(mutated))
    _execute(e, fw, BOOT_SELECTOR_START, BOOT_SELECTOR_STOP, {4: MEDIA})
    require([e.reg(f"r{i}") for i in range(3)] == args,
            "BOOT selector ignores header prefix in bounded fragment")
    return reads, args


def verify(decoded: bytes) -> dict:
    fw, rtos, boot, header = _load(decoded)
    e = _emulator(fw, rtos, boot)
    media = _transfer(e, fw, header)
    copied = _copy_trailer(e, fw, media)
    require(copied == b"\xFF" * TRAILER_BYTES, "updater-derived trailer")
    ff_output = _builder(e, copied)
    require(unpack_from("<I", ff_output, 0x24)[0] == 31 and
            ff_output[0x28:] == b"\xFF" * (128 - 0x28),
            "updater-derived device-info projection")

    markers = b"".join(pack("<I", 0x64000000 | index) for index in range(26))
    control = bytearray(media)
    control[HEADER_BYTES:HEADER_BYTES + TRAILER_BYTES] = markers
    marker_copy = _copy_trailer(e, fw, bytes(control))
    require(marker_copy == markers, "marker trailer control")
    marker_output = _builder(e, marker_copy)
    reads, args = _boot_selector(e, fw, media)

    return {
        "updater_header_bytes": HEADER_BYTES,
        "boot1_write_blocks": 2,
        "boot1_write_bytes": len(media),
        "updater_padding_bytes": len(media) - HEADER_BYTES,
        "updater_padding_value": "0xff",
        "boot_copy": {
            "start": hex(BOOT_COPY_START),
            "memcpy": hex(BOOT_MEMCPY),
            "source_buffer": hex(MEDIA),
            "source_offset": hex(HEADER_BYTES),
            "destination": hex(HANDOFF),
            "bytes": TRAILER_BYTES,
            "word_reads": TRAILER_BYTES // 4,
            "word_writes": TRAILER_BYTES // 4,
        },
        "updater_derived_handoff": {
            "unique_byte_values": sorted(set(copied)),
            "sha256": sha256(copied).hexdigest(),
        },
        "marker_control": {
            "words": 26,
            "exact_copy": marker_copy == markers,
            "builder_output_sha256": sha256(marker_output).hexdigest(),
        },
        "rtos_device_info_builder": {
            "entry": hex(BUILDER),
            "gate_offset": "0x8",
            "first_word_bits_to_output_0x24": "26:22",
            "updater_derived_output_0x24": unpack_from("<I", ff_output, 0x24)[0],
            "updater_derived_output_0x28_through_0x7c": "0xff bytes",
            "source_is_post_header_trailer_not_bootpara": True,
        },
        "boot_selector_fragment": {
            "start": hex(BOOT_SELECTOR_START),
            "header_read_offsets": [hex(offset) for offset, size in reads],
            "header_read_sizes": [size for offset, size in reads],
            "first_table_read_arguments": [hex(value) for value in args],
            "mutating_header_0x0_through_0x3f_changes_arguments": False,
        },
        "scope": "Original RTOS header constructor and transfer routine, original BOOT copy and "
                 "selection fragments, and original RTOS device-info builder. Allocation and the "
                 "lowest write are modeled; the captured two-block write is copied by the host to "
                 "the later BOOT read buffer. No persistence, reset, physical storage, Boot ROM, "
                 "device information, controller side effect or camera boot is observed.",
    }


def main():
    parser = argparse.ArgumentParser(
        description="Verify the updater/BOOT/RTOS post-header trailer handoff")
    parser.add_argument("decoded", type=Path, help="private verified decoded image")
    parser.add_argument("--compare", type=Path, help="compare with a saved JSON result")
    args = parser.parse_args()
    result = verify(args.decoded.read_bytes())
    if args.compare:
        require(result == json.loads(args.compare.read_text()), "saved result comparison")
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()

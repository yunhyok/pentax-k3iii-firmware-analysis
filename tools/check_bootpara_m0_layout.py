"""Verify how the updater turns BOOTPARA + the M0 record into boot1 writes.

The original ARM record handler, image-write caller, block rounding helper and
transfer routine are executed.  Allocation and the lowest storage write are
modeled in RAM; no camera or physical storage is used.
"""
from hashlib import sha256
from struct import pack, unpack_from

from check_parameter_records import IMAGE, record, require

HANDLER = 0x52FF2BA4
HANDLER_EXIT = 0x52FF2A6C
IMAGE_WRITER = 0x52FF21C8
TRANSFER = 0x52FF5708
BLOCK_COUNT = 0x532974A8
BLOCK_SIZE = 0x532971DC
DIAGNOSTIC = 0x530FCED4
BOOT1_WRAPPER = 0x52FF5AD0


def _rtos(decoded):
    import k3iii_tuning_emulator as fw

    image = decoded[fw.RTOS_OFFSET:fw.RTOS_OFFSET + fw.RTOS_SIZE]
    require(sha256(image).hexdigest() == fw.RTOS_SHA256, "RTOS SHA-256")
    return fw, image


def _run_kind3(fw, rtos, bootpara, declared_length):
    from unicorn import UC_HOOK_MEM_WRITE

    e = fw.Emulator(rtos)
    context = e.alloc(0x100)
    parameters = e.alloc(0x80)
    m0_header = e.alloc(0x20)
    before = bytearray(bootpara)
    before[12:16] = pack("<I", 0xA5A50003)
    e.u.mem_write(parameters, bytes(before))
    e.u.mem_write(m0_header, b"M0".ljust(8, b"\0") + pack("<HHI", 3, 0,
                                                                    declared_length))
    e.w32(context + 0x3C, parameters)
    writes = []

    def write_hook(em, access, address, size, value, data):
        writes.append({"pc": hex(e.reg("pc")), "offset": hex(address - parameters),
                       "size": size, "value": hex(value & 0xFFFFFFFF)})

    e.u.hook_add(UC_HOOK_MEM_WRITE, write_hook, begin=parameters,
                 end=parameters + len(bootpara) - 1)

    def halt(em):
        em.u.reg_write(em._reg.UC_ARM_REG_PC, fw.STOP)

    e.watch[HANDLER_EXIT] = halt
    for index in range(13):
        e.u.reg_write(getattr(e._reg, f"UC_ARM_REG_R{index}"), 0)
    e.u.reg_write(e._reg.UC_ARM_REG_R5, m0_header)
    e.u.reg_write(e._reg.UC_ARM_REG_R6, context)
    e.u.reg_write(e._reg.UC_ARM_REG_R7, m0_header + 16)
    e.u.reg_write(e._reg.UC_ARM_REG_SP, fw.STACK - 0x1000)
    e.u.reg_write(e._reg.UC_ARM_REG_LR, fw.STOP)
    e.u.reg_write(e._reg.UC_ARM_REG_CPSR, 0x13)
    e.u.emu_start(HANDLER, fw.STOP, count=100)
    after = e.read(parameters, len(bootpara))
    expected = bytearray(before)
    expected[12:16] = pack("<I", declared_length)
    require(after == expected, "kind 3 changes only BOOTPARA +0xc")
    require(e.r32(context + 0x2C) == m0_header + 16, "M0 payload pointer")
    require(writes == [{"pc": "0x52ff2bb4", "offset": "0xc", "size": 4,
                        "value": hex(declared_length)}], "kind 3 BOOTPARA write")
    return {"declared_length": hex(declared_length),
            "stored_length": hex(unpack_from("<I", after, 12)[0])}


def _make_storage(e):
    storage = e.alloc(0x100)
    vtable = e.alloc(0x100)
    e.w32(storage, vtable)
    e.w32(vtable + 0x4C, BLOCK_SIZE)
    return storage, vtable


def _run_image_writer(fw, rtos, start_bytes, length_bytes):
    e = fw.Emulator(rtos)
    context = e.alloc(0x100)
    storage, _ = _make_storage(e)
    writer = e.alloc(0x100)
    parameters = e.alloc(0x80)
    payload = e.alloc(0x100)
    e.w32(context + 8, storage)
    e.w32(context + 0x2C, payload)
    e.w32(context + 0x3C, parameters)
    e.w32(context + 0x4C, writer)
    e.w32(parameters + 0x0C, length_bytes)
    e.w32(parameters + 0x10, start_bytes)
    calls = []
    e.stubs[DIAGNOSTIC] = 0
    e.stubs[BOOT1_WRAPPER] = lambda em: (
        calls.append(tuple(em.reg(f"r{i}") for i in range(4))), 1)[1]
    require(e.call(IMAGE_WRITER, context, limit=1000) == 1, "image writer return")
    expected_lba = (start_bytes + 511) // 512
    require(calls == [(writer, expected_lba, length_bytes, payload)],
            "image writer arguments")
    return {"start_bytes": start_bytes, "start_lba": expected_lba,
            "length_bytes": length_bytes}


def _run_transfer(fw, rtos, start_lba, payload_bytes):
    e = fw.Emulator(rtos)
    storage, vtable = _make_storage(e)
    writer = e.alloc(0x100)
    allocator = e.alloc(0x100)
    allocator_vtable = e.alloc(0x100)
    payload = e.alloc(payload_bytes)
    source = bytes((index * 37 + 11) & 0xFF for index in range(payload_bytes))
    e.u.mem_write(payload, source)
    e.w32(writer + 4, allocator)
    e.w32(writer + 8, storage)
    e.w32(allocator, allocator_vtable)
    alloc_fn, free_fn, write_fn = fw.STOP + 0x100, fw.STOP + 0x104, fw.STOP + 0x108
    e.w32(allocator_vtable + 8, alloc_fn)
    e.w32(allocator_vtable + 12, free_fn)
    e.w32(vtable + 0x2C, write_fn)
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
        data = em.read(em.reg("r3"), blocks * 512)
        writes.append((em.reg("r1"), blocks, em.reg("r3"), data))
        return 1

    e.stubs[alloc_fn] = allocate
    e.stubs[free_fn] = free
    e.stubs[0x526AB2A8] = memset
    e.stubs[0x526AAC80] = memcpy
    e.stubs[write_fn] = lower_write
    require(e.call(TRANSFER, writer, start_lba, payload_bytes, payload, limit=5000) == 1,
            "transfer return")
    blocks = (payload_bytes + 511) // 512
    require(len(writes) == 1 and writes[0][:2] == (start_lba, blocks),
            "lower write location and blocks")
    data = writes[0][3]
    require(data[:payload_bytes] == source, "payload copy")
    padding = data[payload_bytes:]
    require(padding == b"\xFF" * len(padding), "0xff transfer padding")
    if payload_bytes % 512:
        require(allocations == [blocks * 512] and len(frees) == 1 and
                writes[0][2] != payload, "unaligned transfer buffer")
    else:
        require(not allocations and not frees and writes[0][2] == payload,
                "aligned direct transfer")
    return {"payload_bytes": payload_bytes, "blocks": blocks,
            "written_bytes": len(data), "padding_bytes": len(padding),
            "padding_value": "0xff" if padding else None,
            "temporary_buffer": bool(allocations)}


def verify(decoded: bytes) -> dict:
    require(sha256(decoded).hexdigest() == IMAGE, "decoded image SHA-256")
    bootpara = record(decoded, 0, b"BOOTPARA", 5, 72)
    m0 = record(decoded, 0x4A8, b"M0", 3, 92164, slot=0)
    fw, rtos = _rtos(decoded)
    require(len(m0) == 92164, "M0 payload length")
    lengths = (0, 1, 511, 512, 513, len(m0), 0xFFFFFFFF)
    kind3 = [_run_kind3(fw, rtos, bootpara, length) for length in lengths]
    starts = (0, 1, 511, 512, 513, unpack_from("<I", bootpara, 16)[0])
    writer = [_run_image_writer(fw, rtos, start, len(m0)) for start in starts]
    original = _run_transfer(fw, rtos, 4, len(m0))
    aligned = _run_transfer(fw, rtos, 4, 1024)
    original_words = list(unpack_from("<18I", bootpara))
    require(original_words[3] == 0 and original_words[4] == 0x800,
            "original BOOTPARA fields")
    require(original == {"payload_bytes": 92164, "blocks": 181,
                         "written_bytes": 92672, "padding_bytes": 508,
                         "padding_value": "0xff", "temporary_buffer": True},
            "original M0 transfer layout")
    return {
        "m0_handler": "0x52ff2ba4",
        "m0_payload_pointer_store": {"pc": "0x52ff2bb0", "context_offset": "0x2c"},
        "m0_length_store": {"pc": "0x52ff2bb4", "bootpara_offset": "0xc"},
        "kind3_probe_cases": kind3,
        "image_writer": "0x52ff21c8",
        "start_bytes_field": "0x10",
        "length_bytes_field": "0xc",
        "block_bytes": 512,
        "start_rounding_cases": writer,
        "original": {
            "m0_payload_bytes": len(m0),
            "bootpara_start_bytes": original_words[4],
            "start_lba": 4,
            "payload_blocks": original["blocks"],
            "written_bytes": original["written_bytes"],
            "padding_bytes": original["padding_bytes"],
            "padding_value": original["padding_value"],
            "header_bytes": 632,
            "header_blocks": 2,
            "unwritten_gap_lbas_between_header_and_m0": [2, 3],
        },
        "transfer_cases": [original, aligned],
        "diagnostic_name_boundary": "The RTOS diagnostic calls this the boot image; the pointer "
                                    "and length verified here come from the M0 record.",
        "scope": "Original RTOS kind-3 handler, image writer, 512-byte block rounding and transfer "
                 "routine. Synthetic RAM objects, allocator and lowest storage write are modeled. "
                 "The LBA 2-3 gap is derived from the verified header and M0 write ranges. Physical "
                 "media contents, power-loss behavior, Boot ROM interpretation and device boot are "
                 "not observed.",
    }

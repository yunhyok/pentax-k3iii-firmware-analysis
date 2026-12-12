"""Cross-check the K-3 III 2.20 DSP partition with the original ARM loader.

The caller supplies the decoded image. This runs the BOOT marker reset and
RTOS layout and load routines separately. Driver reads use an in-memory
copy of the DSP record. No device I/O, DSP execution or file export.
"""
from hashlib import sha256
from struct import unpack_from


DECODED = "7ff301d585ef7adcd620a15575faa39b4227cc5a27eaa8d754efe50f667a30f9"
BOOT_BASE, TABLE = 0x50B00000, 0x50B70100
EMMC_VTABLE, READ = 0x53CB1638, 0x53297938
SLOT, MARKER, READY = 0x54525578 + 3 * 16, 0x50ADF004, 0xA55A5AA5
DEST, SIZE = 0x52100000, 0x400000
DISPATCH, LOADER, INDEX_READ = 0x52FF2A24, 0x5319C17C, 0x52FF568C


def require(ok, label):
    if not ok:
        raise ValueError(label)


def verify(decoded: bytes) -> dict:
    require(sha256(decoded).hexdigest() == DECODED, "expected decoded K-3 III 2.20")
    import k3iii_tuning_emulator as fw

    part = decoded[0x294:0x4A8]
    boot = decoded[0x16CCC:0x1C18C]
    rtos = decoded[fw.RTOS_OFFSET:fw.RTOS_OFFSET + fw.RTOS_SIZE]
    dsp = decoded[0x186996C:0x186996C + SIZE]
    require(unpack_from("<8sHHI", part) == (b"PARTPARA", 2, 65535, 516), "PARTPARA header")
    require(unpack_from("<8sHHI", decoded, 0x186995C) == (b"DSP".ljust(8, b"\0"), 4, 2, SIZE),
            "DSP header")
    require(sha256(rtos).hexdigest() == fw.RTOS_SHA256, "RTOS")
    capacity, target, count, entry = unpack_from("<4I", part, 16 + 4 + 2 * 16)
    require((capacity, target, count, entry) == (SIZE, DEST, 0, 0), "index 2 parameters")
    lba = unpack_from("<I", part, 16)[0] + sum(
        (unpack_from("<I", part, 20 + i * 16)[0] + 511) // 512 for i in range(2))
    first = unpack_from("<I", dsp)[0]
    require(first & 0xFFF00000 == target, "first word address range")

    e = fw.Emulator(rtos)
    for start, length in ((BOOT_BASE, 0x10000), (0x50B70000, 0x20000),
                          (0x50ADF000, 0x1000), (DEST, SIZE)):
        e.u.mem_map(start, length)
    e.u.mem_write(BOOT_BASE, boot)
    name, width, addr, flag = unpack_from("<4I", e.read(SLOT, 16))
    require(e.read(name, 6) == b"DspFw\0" and (width, addr, flag) == (SIZE, DEST, MARKER),
            "DspFw resource slot")
    require(e.r32(EMMC_VTABLE + 0x30) == READ and e.r32(EMMC_VTABLE + 0x4C) == 0x532971DC,
            "eMMC virtual methods")

    def stop(em):
        em.u.reg_write(em._reg.UC_ARM_REG_PC, fw.STOP)

    # The BOOT fragment clears a group of readiness markers before storage init.
    e.w32(MARKER, READY)
    e.stubs[0x50B01538] = 0

    def observe_clear(em):
        require(em.reg("lr") == MARKER and em.reg("r3") == 0, "DspFw marker reset")

    e.watch[0x50B00B30] = observe_clear
    e.watch[0x50B00B58] = stop
    e.call(0x50B00A74, limit=256)
    require(e.r32(MARKER) == 0, "BOOT marker clear")
    cleared = e.r32(MARKER)

    manager, partition, driver, context, resource = (e.alloc(0x100) for _ in range(5))
    record = e.alloc(len(part))
    e.u.mem_write(record, part)
    e.call(0x52FF52D4, partition, limit=100)
    for at, value in ((manager + 8, partition), (manager + 16, resource),
                      (partition + 8, driver), (partition + 20, TABLE),
                      (driver, EMMC_VTABLE), (context + 8, driver), (context + 0x4C, partition)):
        e.w32(at, value)
    e.stubs.update({0x52FEE52C: manager, 0x530FCED4: 0})

    def setup(em):
        for reg, value in ((4, len(part)), (5, record), (6, context), (9, 1)):
            em.u.reg_write(getattr(em._reg, f"UC_ARM_REG_R{reg}"), value)

    e.watch[DISPATCH] = setup
    e.watch[0x52FF2BDC] = stop
    requests, reads, checks = [], [], []

    def observe(em):
        require(em.reg("r0") == partition, "read object")
        requests.append((em.reg("r1"), em.reg("r2"), em.reg("r3")))

    def media(em):
        require(em.reg("r0") == driver, "driver object")
        args = (em.reg("r1"), em.reg("r2"), em.reg("r3"))
        require(args == (lba, SIZE // 512, DEST), "driver read arguments")
        reads.append(args)
        em.u.mem_write(DEST, dsp)
        return 1

    e.watch[INDEX_READ] = observe
    e.stubs[READ] = media

    def word_check(em):
        cached = em.reg("pc") == 0x5319C2A8
        require(em.reg("r2") == first and em.reg("r3") == (first & 0xFFF00000), "word mask")
        require(em.reg("r5" if cached else "r1") == DEST, "comparison address")
        checks.append("ready" if cached else "read")

    e.watch[0x5319C24C] = word_check
    e.watch[0x5319C2A8] = word_check
    rows = []
    for bank in (0, 1):
        # A supplied bank selector exercises both descriptor copies independently.
        e.u.mem_write(TABLE, bytes(0x10E00))
        e.w8(partition + 0x10, bank)
        e.call(DISPATCH, limit=20000)
        block = TABLE + 2 * 0x870
        desc = block + bank * 0x434
        require(e.r32(context + 0x48) == 32 and e.r32(block) == SIZE, "layout capacity")
        require((e.r32(desc + 8), e.r32(desc + 12), e.r32(desc + 16)) == (DEST, 0, lba),
                "layout descriptor")
        e.w32(MARKER, cleared)
        e.u.mem_write(DEST, bytes(SIZE))
        requests.clear()
        reads.clear()
        checks.clear()
        for cached in (False, True):
            obj = e.alloc(0x100)
            result = e.call(LOADER, obj, 0, 0, 0, limit=3000)
            require(result == 1 and e.r32(obj + 4) == 2, "loader status")
            require(e.r32(MARKER) == READY and e.read(DEST, SIZE) == dsp, "DSP in RAM")
            require(requests == [(2, SIZE, DEST)] and reads == [(lba, SIZE // 512, DEST)],
                    "expected a single transfer over both calls")
            require(checks == (["read", "ready"] if cached else ["read"]), "first word check")
        require(not e.asserts and not e.bad_access, "emulation errors")
        rows.append({"bank": bank, "index": requests[0][0], "requested_bytes": requests[0][1],
                     "lba": hex(reads[0][0]), "sectors": reads[0][1], "destination": hex(reads[0][2]),
                     "ram_sha256": sha256(e.read(DEST, SIZE)).hexdigest(),
                     "first_call_reads": 1, "ready_call_reads": 0, "ready_marker": hex(e.r32(MARKER))})
    return {
        "boot_clear_pc": "0x50b00b30", "marker": hex(MARKER), "after_boot_clear": cleared,
        "partpara_payload_offset": "0x24", "partition_index": 2, "resource_slot": 3,
        "resource_name": "DspFw", "slot_address": hex(SLOT), "layout": "0x52ff1ea8",
        "loader": hex(LOADER), "indexed_read": hex(INDEX_READ), "modeled_read": hex(READ),
        "first_word_comparisons": ["0x5319c24c", "0x5319c2a8"],
        "first_u32le": hex(first), "first_u32le_masked_fff00000": hex(first & 0xFFF00000),
        "cases": rows,
        "scope": "Separate BOOT reset and RTOS layout/load calls. Synthetic objects and bank selection. "
                 "The eMMC read is modeled using the decoded DSP bytes. No physical LBA measurement, "
                 "full boot, DSP execution or inference of an entry point from the first word.",
    }

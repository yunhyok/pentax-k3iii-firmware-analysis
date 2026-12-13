"""K-3 Mark III 2.20 peripheral images. Offline layout and Thumb startup checks.

No camera I/O or extraction. Hardware setup is omitted, the vector handoff is
entered at an intermediate address, and the RX image is examined statically.
"""
from hashlib import sha256
from struct import unpack_from

DECODED = "7ff301d585ef7adcd620a15575faa39b4227cc5a27eaa8d754efe50f667a30f9"
SRIC = 0x2D1DD9C
CPU = 0x2D3BDAC
RX_BASE = 0xFFFE0000
RAM = 0x20000000


def require(test, label):
    if not test:
        raise ValueError(label)


def u32(data, offset):
    return unpack_from("<I", data, offset)[0]


def record(data, pos, name, kind, size, digest):
    require(unpack_from("<8sHHI", data, pos - 16) == (name.ljust(8, b"\0"), kind, 0, size),
            "record header")
    image = data[pos:pos + size]
    require(sha256(image).hexdigest() == digest, "record hash")
    return image


def expand(data, expected):
    """Independent reconstruction of the second region in each startup table."""
    out = bytearray()
    pos = 0
    while len(out) < expected:
        require(pos < len(data), "short stream")
        tag = data[pos]
        pos += 1
        literal, run = tag & 7, tag >> 4
        if not literal:
            literal = data[pos]
            pos += 1
        if not run:
            run = data[pos]
            pos += 1
        require(0 < literal <= len(data) - pos + 1, "invalid literal count")
        out.extend(data[pos:pos+literal-1])
        pos += literal - 1
        if tag & 8:
            distance = data[pos]
            pos += 1
            require(0 < distance <= len(out), "bad repeat distance")
            for _ in range(run + 2):
                out.append(out[-distance])
        else:
            out.extend(bytes(run))
    require(len(out) == expected and 0 <= len(data) - pos <= 3 and not any(data[pos:]),
            "expansion boundary")
    return bytes(out), pos


def startup(image, offset, init, runtime, end):
    from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_MCLASS, UC_MODE_THUMB, Uc
    from unicorn.arm_const import (
        UC_ARM_REG_LR,
        UC_ARM_REG_PC,
        UC_ARM_REG_R0,
        UC_ARM_REG_R1,
        UC_ARM_REG_R2,
        UC_ARM_REG_SP,
    )

    # Inspect the observed words through the last nonzero slot at +0x270.
    words = unpack_from("<157I", image, offset)
    sp, reset = words[:2]
    require([i for i, v in enumerate(words) if not v] == [7, 8, 9, 10, 13], "reserved slots")
    handlers = [v for v in words[1:] if v]
    require(all(v & 1 for v in handlers), "Thumb addresses")
    require(all(offset <= v < (0x8000 if not offset else len(image)) or
                RAM <= v < RAM + 65536 for v in handlers), "handler range")
    table_rel = runtime + 0x34
    start = table_rel + u32(image, table_rel)
    stop = table_rel + u32(image, table_rel + 4)
    require(stop - start == 48 and stop < len(image), "three startup regions")
    rows = [unpack_from("<4I", image, p) for p in range(start, stop, 16)]
    require(rows[0][0] + rows[0][2] == rows[1][0] and rows[2][1] + rows[2][2] == sp,
            "region boundaries")
    core = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
    core.mem_map(0, len(image))
    core.mem_write(0, image)
    core.mem_map(RAM, 65536)
    core.mem_write(RAM, b"\xa5" * 65536)
    core.reg_write(UC_ARM_REG_SP, sp)
    seen = []

    def watch(em, pc, size, user):
        if pc == init:
            seen.append(init)
            em.reg_write(UC_ARM_REG_PC, em.reg_read(UC_ARM_REG_LR))
        elif pc == runtime:
            seen.append(runtime)
        elif pc in ops and pc not in seen:
            args = tuple(em.reg_read(reg) for reg in (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2))
            require(args == ops[pc], "startup dispatch parameters")
            seen.append(pc)

    ops = {row[3]: row[:3] for row in rows}
    core.hook_add(UC_HOOK_CODE, watch)
    core.emu_start(reset, end, count=100000)
    require(core.reg_read(UC_ARM_REG_PC) == end and seen == [init, runtime, *ops],
            "startup trace")
    rebuilt, used = expand(image[rows[1][0]:rows[2][0]], rows[1][2])
    copied = image[rows[0][0]:rows[1][0]]
    results = []
    for (src, dst, size, routine), action, expected in zip(
            rows, ("copy", "expand", "zero"), (copied, rebuilt, bytes(rows[2][2]))):
        data = bytes(core.mem_read(dst, size))
        require(data == expected, "RAM mismatch")
        results.append({"method": action, "routine": hex(routine), "destination": hex(dst),
                        "bytes": size, "source": hex(src) if action != "zero" else None,
                        "source_bytes": {"copy": size, "expand": used, "zero": 0}[action],
                        "sha256": sha256(data).hexdigest()})
    ram_slots = [i for i, v in enumerate(words) if i and v >= RAM]
    for slot in ram_slots:
        off = words[slot] - 1 - rows[0][1]
        require(0 <= off < len(copied) - 1 and copied[off:off+2] != bytes(2), "RAM handler")
    return {"vector_offset": hex(offset), "initial_sp": hex(sp), "reset_word": hex(reset),
            "vectors_nonzero_excluding_sp": len(handlers), "ram_handler_slots": ram_slots,
            "hardware_init_skipped": hex(init), "runtime": hex(runtime), "stop": hex(end),
            "region_table": hex(start), "memory_checks": results}


def handoff(image):
    from unicorn import UC_ARCH_ARM, UC_MODE_MCLASS, UC_MODE_THUMB, Uc
    from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_PC

    em = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
    em.mem_map(0, len(image))
    em.mem_write(0, image)
    em.mem_map(RAM, 65536)
    em.mem_map(0xE000E000, 4096)
    em.emu_start(0x1707, 0xB73C, count=20)
    require(em.reg_read(UC_ARM_REG_PC) == 0xB73C and em.reg_read(UC_ARM_REG_LR) == 0x1719,
            "second reset destination")
    require(u32(em.mem_read(0xE000ED08, 4), 0) == 0x8000 and
            u32(em.mem_read(0x2000872C, 4), 0) == u32(image, 0x8004), "vector selection")
    return {"slice_start": "0x1706", "vector_base_write": "0x170a", "vector_base": "0x8000",
            "branch": "0x1716", "destination": "0xb73c"}


def sric_labels(image):
    # Execute the original PC-relative argument setup only, without logging.
    from unicorn import UC_ARCH_ARM, UC_MODE_MCLASS, UC_MODE_THUMB, Uc
    from unicorn.arm_const import UC_ARM_REG_PC, UC_ARM_REG_R0
    em = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
    em.mem_map(0, len(image))
    em.mem_write(0, image)
    result = {}
    for pc, label in ((0x16B10, "AccGain"), (0x16B72, "Gyro0"), (0x16BDA, "Hall0"),
                      (0x16C90, "Hall Limit"), (0x16CE6, "SrGain"), (0x16FB8, "Hall0(RRS)"),
                      (0x17070, "Hall Limit(Crop)"), (0x170DA, "Hall0(Crop)")):
        em.emu_start(pc | 1, 0x17A7C, count=2)
        addr = em.reg_read(UC_ARM_REG_R0)
        require(em.reg_read(UC_ARM_REG_PC) == 0x17A7C and
                image[addr:].startswith(label.encode("ascii") + b":"), "label argument")
        result[label] = {"argument_setup": hex(pc), "label": hex(addr)}
    return result


def cpu_layout(image):
    require(len(image) + RX_BASE == 1 << 32 and image[0xE0:0xEA] == b"Ricoh K3_3", "CPU model")
    fixed = unpack_from("<12I", image, 0x1FFD0)
    require(fixed[-1] == RX_BASE and len(set(fixed[:-1])) == 4, "fixed table")
    for ptr in fixed[:-1]:
        offset = ptr - RX_BASE
        require(0 <= offset < 0x1A102 and image[offset+1:offset+3] == b"\x7f\x95",
                "fixed handler suffix")
    table = u32(image, 0x10) - RX_BASE
    require(table == 0xA54, "table address in CPU startup")
    vectors = unpack_from("<256I", image, table)
    populated = [v-RX_BASE for v in vectors if v]
    require(len(populated) == len(set(populated)) == 125 and
            all(0 <= off < 0x1A102 for off in populated), "vector candidate bounds")
    rte_vectors = [index for index, address in enumerate(vectors)
                   if address and image[address-RX_BASE:address-RX_BASE+2] == b"\x7f\x95"]
    nontrivial = [index for index, address in enumerate(vectors)
                  if address and image[address-RX_BASE:address-RX_BASE+2] != b"\x7f\x95"]
    require(len(rte_vectors) == 95 and len(nontrivial) == 30, "RTE vector targets")

    # RXv1 instruction encodings from R01US0032EJ0130.  This is the complete
    # compiler-generated interrupt wrapper: save R14-R15 and R1-R5, enable I,
    # BSR.A, restore both ranges, then RTE.  The signed BSR.A displacement is
    # relative to the address of the instruction itself.
    wrapper_head = b"\x6e\xef\x6e\x15\x7f\xa8\x05"
    wrapper_tail = b"\x6f\x15\x6f\xef\x7f\x95"
    wrappers = []
    for index in nontrivial:
        handler = vectors[index] - RX_BASE
        if image[handler:handler+7] != wrapper_head or image[handler+10:handler+16] != wrapper_tail:
            continue
        displacement = int.from_bytes(image[handler+7:handler+10], "little", signed=True)
        target = handler + 6 + displacement
        require(0 <= target < 0x1A102 and any(image[target:target+8]), "BSR.A target")
        wrappers.append({"vector": index, "handler_offset": hex(handler),
                         "call_target_offset": hex(target)})
    require(len(wrappers) == 18, "standard interrupt wrappers")
    wrapper_indexes = [row["vector"] for row in wrappers]
    complex_indexes = [index for index in nontrivial if index not in wrapper_indexes]
    require(complex_indexes == [0, 64, 65, 66, 67, 69, 70, 71, 246, 247, 248, 249],
            "complex vector indexes")
    require([index for index in range(64, 72) if index in rte_vectors] == [68], "IRQ RTE stub")
    labels = {}
    for pos, label in (
        (0x1163, "KB582CPU project RX113"), (0x3A0B, "Shutter Charge Timer"),
        (0x5264, "Mirror Up Timer"), (0x5B94, "Mirror Down Timer"),
        (0xA3E9, "Mirror Shutter Initialize"), (0xA407, "Mirror Initialize"),
        (0xA41C, "Shutter Initialize"),
    ):
        address = u32(image, pos)
        off = address - RX_BASE
        require(image[pos-2:pos] == b"\xfb\x12" and 0 <= off < len(image) and
                image[off:].startswith(label.encode("ascii")), "RX label reference")
        pointer = image[pos:pos+4]
        occurrences = []
        start = 0
        while True:
            found = image.find(pointer, start)
            if found < 0:
                break
            occurrences.append(found)
            start = found + 1
        instruction_occurrences = [found for found in occurrences
                                   if image[found-2:found] == b"\xfb\x12"]
        expected = 4 if label == "KB582CPU project RX113" else 1
        require(len(occurrences) == expected and instruction_occurrences == [pos],
                "RX label pointer census")
        labels[label] = {"pointer_offset": hex(pos), "label_offset": hex(off),
                         "exact_pointer_occurrences": len(occurrences),
                         "instruction_references": len(instruction_occurrences)}
    require(not any(image[0x1A102:0x1FF80]), "zero run")
    return {"address_base": hex(RX_BASE), "reset_word": hex(fixed[-1]),
            "fixed_nonreset_words": len(fixed)-1, "fixed_distinct_handlers": len(set(fixed[:-1])),
            "vector_table_candidate": {
                "offset": hex(table), "entries": len(vectors),
                "zero_entries": len(vectors) - len(populated),
                "distinct_nonzero": len(populated),
                "immediate_rte": len(rte_vectors),
                "nontrivial": len(nontrivial),
                "standard_call_wrappers": wrappers,
                "complex_vector_indexes": complex_indexes,
                "external_irq0_to_irq7": {
                    "vector_range": [64, 71],
                    "nontrivial": [64, 65, 66, 67, 69, 70, 71],
                    "immediate_rte": [68],
                },
            },
            "pointer_checks": labels, "zero_run": {"start": "0x1a102", "end_exclusive": "0x1ff80"},
            "references": {
                "hardware": "https://www.renesas.com/en/document/man/rx113-group-user-s-manual-hardware#page=80",
                "instruction_set": "https://www.renesas.com/en/document/mas/rx-family-rxv1-instruction-set-architecture-users-manual-software-rev130#page=184",
                "compiler_interrupts": "https://tool-support.renesas.com/autoupdate/support/onlinehelp/csp/V8.08.00/CS%2B.chm/Compiler-CCRX.chm/Output/ccrx04c0204y.html",
                "irq_vectors": "https://www.renesas.com/en/document/apn/rx-family-irq-module-using-firmware-integration-technology#page=8",
            }}


def verify(decoded: bytes) -> dict:
    require(sha256(decoded).hexdigest() == DECODED, "expected K-3 III 2.20 decoded.bin")
    sric = record(decoded, SRIC, b"SRIC", 9, 122880,
                  "e4c86ba271cd2135c12845bb308514326cc92ff440bca870b1a4442c947364c1")
    cpu = record(decoded, CPU, b"CPU", 7, 131072,
                 "f4c7e6df2f9879e2944385fa3cea955aca35a4017a21ef76dbadf48e2bcdde60")
    rtos = decoded[0x1C19C:0x1C19C+25483200]
    project = u32(decoded, 0x1E1CC)
    repeated = project | (project << 16)
    require(project == 582 and repeated == u32(sric, 0x83D0) == u32(sric, 0x1DFF8) ==
            u32(cpu, 0x70) == u32(cpu, 0x1FFC0) == u32(decoded, 0x1E214), "project")
    version = u32(sric, 0x83D4)
    require(version == 0x02140B1A == u32(decoded, 0x158E450) and
            version.to_bytes(4, "big") == cpu[0x90:0x94] == decoded[0x1E1D4:0x1E1D8],
            "shared version fields")
    evidence = {}
    for label in ("SricCommCommand17SrGyroDataRequest", "SricCommCommand20SrGyroRegDataRequest",
                  "CpuInformationService13MirrorBoxInfo"):
        pos = rtos.find(label.encode("ascii"))
        require(pos >= 0, "RTOS type label")
        evidence[label] = hex(pos + 0x52500000)
    return {
        "model": "PENTAX K-3 Mark III 2.20", "decoded_sha256": DECODED,
        "offsets": "Record-relative unless marked decoded or RTOS VA. End offsets exclusive.",
        "shared": {"project": hex(project), "repeated": hex(repeated),
                   "version_word": hex(version), "version_high": version >> 16,
                   "version_low": version & 0xffff, "version_sric_le": "0x83d4",
                   "version_cpu_be": "0x90", "rtos_type_labels_va": evidence},
        "sric": {"decoded_offset": hex(SRIC), "bytes": len(sric), "sha256": sha256(sric).hexdigest(),
                 "startup": [startup(sric, 0, 0x12CE, 0x404, 0x4DC),
                             startup(sric, 0x8000, 0xB662, 0x8400, 0x84E8)],
                 "handoff": handoff(sric), "format_call": "0x17a7c", "labels": sric_labels(sric)},
        "cpu": {"decoded_offset": hex(CPU), "bytes": len(cpu), "sha256": sha256(cpu).hexdigest(),
                **cpu_layout(cpu)},
        "limits": "SRIC startup, vector handoff and formatting calls are separately replayed slices. "
                  "The initialization of hardware, entry condition for the handoff, exact SRIC chip, "
                  "physical stabilization, actual shutter and mirror behavior and dotted build "
                  "version interpretation were not validated. RX113 identification is static.",
    }

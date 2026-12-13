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


def u24(data, offset):
    return int.from_bytes(data[offset:offset + 3], "little")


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
    vector_sources = {
        0: "BRK", 28: "CMT0 CMI0", 29: "CMT1 CMI1", 30: "CMT2 CMI2",
        31: "CMT3 CMI3", 64: "IRQ0", 65: "IRQ1", 66: "IRQ2", 67: "IRQ3",
        69: "IRQ5", 70: "IRQ6", 71: "IRQ7", 90: "USB0 USBR0",
        92: "RTC ALM", 93: "RTC PRD", 186: "SCI2 ERI2", 187: "SCI2 RXI2",
        188: "SCI2 TXI2", 189: "SCI2 TEI2", 218: "SCI1 ERI1",
        219: "SCI1 RXI1", 220: "SCI1 TXI1", 221: "SCI1 TEI1",
        222: "SCI5 ERI5", 224: "SCI5 TXI5", 225: "SCI5 TEI5",
        246: "RIIC0 EEI0", 247: "RIIC0 RXI0", 248: "RIIC0 TXI0", 249: "RIIC0 TEI0",
    }
    wrappers = []
    for index in nontrivial:
        handler = vectors[index] - RX_BASE
        if image[handler:handler+7] != wrapper_head or image[handler+10:handler+16] != wrapper_tail:
            continue
        displacement = int.from_bytes(image[handler+7:handler+10], "little", signed=True)
        target = handler + 6 + displacement
        require(0 <= target < 0x1A102 and any(image[target:target+8]), "BSR.A target")
        wrappers.append({"vector": index, "source": vector_sources[index],
                         "handler_offset": hex(handler),
                         "call_target_offset": hex(target)})
    require(len(wrappers) == 18, "standard interrupt wrappers")
    wrapper_indexes = [row["vector"] for row in wrappers]
    complex_indexes = [index for index in nontrivial if index not in wrapper_indexes]
    require(complex_indexes == [0, 64, 65, 66, 67, 69, 70, 71, 246, 247, 248, 249],
            "complex vector indexes")
    require(set(vector_sources) == set(nontrivial), "named nontrivial vectors")
    complex_vectors = [{"vector": index, "source": vector_sources[index],
                        "handler_offset": hex(vectors[index]-RX_BASE)}
                       for index in complex_indexes]
    require([index for index in range(64, 72) if index in rte_vectors] == [68], "IRQ RTE stub")

    # Decode only the immediate-register and memory-bit forms needed for the
    # external IRQ gates. This remains independent of a host disassembler.
    def immediate_register(pos):
        require(image[pos] == 0xfb and image[pos + 1] & 0xf in (2, 0xe),
                "RX immediate-register instruction")
        width = 4 if image[pos + 1] & 0xf == 2 else 3
        return image[pos + 1] >> 4, int.from_bytes(image[pos + 2:pos + 2 + width], "little")

    def relative_target(pos, width):
        require(image[pos] in (0x05, 0x39), "RX relative call")
        displacement = int.from_bytes(image[pos + 1:pos + 1 + width],
                                      "little", signed=True)
        return pos + displacement

    def memory_bit(pos, immediate_pos):
        register, address = immediate_register(immediate_pos)
        opcode, operand = image[pos:pos + 2]
        require(opcode in (0xf0, 0xf2) and operand >> 4 == register,
                "RX memory-bit instruction")
        action = "clear" if operand & 8 else "set"
        bit = operand & 7
        if opcode == 0xf2:
            address += int.from_bytes(image[pos + 2:pos + 4], "little")
        return address, bit, action

    irq_specs = {
        64: ((0x183A9, 0x183A4), (0x183AD, 0x183A4)),
        65: ((0x183C6, 0x183C1), (0x183CA, 0x183C1)),
        66: ((0x183EB, 0x183E6), (0x183EF, 0x183E6)),
        67: ((0x18410, 0x1840B), (0x18414, 0x1840B), (0x1841D, 0x1840B)),
        69: ((0x1846E, 0x18469), (0x18475, 0x18470), (0x1848A, 0x18469)),
        70: ((0x184DA, 0x184D5), (0x184DE, 0x184D5)),
        71: ((0x184F8, 0x184F3), (0x184FC, 0x184F3)),
    }
    irq_gate_rows = []
    for vector, specs in irq_specs.items():
        operations = [memory_bit(*spec) for spec in specs]
        request = 0x87000 + vector
        require((0x87208, vector & 7, "clear") in operations and
                (request, 0, "clear") in operations, "IRQ ICU gate sequence")
        reenable = (0x87208, vector & 7, "set") in operations
        require(reenable == (vector in (67, 69)), "IRQ static re-enable path")
        irq_gate_rows.append({
            "vector": vector, "source": vector_sources[vector],
            "request_register": f"IR{vector:03d}", "request_address": hex(request),
            "enable_register": "IER08", "enable_address": "0x87208",
            "enable_bit": vector & 7, "entry_clears_request_and_enable": True,
            "static_reenable_path": reenable,
            "request_clear_is_conditional": vector == 71,
        })
    irq_gate_flow = {
        "vectors": [row["vector"] for row in irq_gate_rows],
        "request_registers": [row["request_register"] for row in irq_gate_rows],
        "request_addresses": [row["request_address"] for row in irq_gate_rows],
        "enable_register": "IER08", "enable_address": "0x87208",
        "enable_bits": [row["enable_bit"] for row in irq_gate_rows],
        "entry_clear_vectors": [row["vector"] for row in irq_gate_rows
                                if row["entry_clears_request_and_enable"]],
        "static_reenable_vectors": [row["vector"] for row in irq_gate_rows
                                    if row["static_reenable_path"]],
        "conditional_request_clear_vectors": [row["vector"] for row in irq_gate_rows
                                              if row["request_clear_is_conditional"]],
    }

    # IRQ0-3/5 feed a common 56-byte RAM window.  Decode the small immediate
    # arguments and BSR.A targets independently, then model the exact writes.
    # The argument is a byte displacement even though the backing window is
    # also traversed as fourteen 32-bit words by adjacent helpers.
    def small_immediate(pos, register):
        opcode, operand = image[pos:pos + 2]
        require(opcode == 0x66 and operand & 0xf == register,
                "RX small immediate")
        return operand >> 4

    irq_mask_target = 0x169EC
    direct_irq_routes = {
        64: [(0x183AF, 0x183B1)],
        65: [(0x183CC, 0x183CE)],
        66: [(0x183F1, 0x183F3)],
        67: [(0x18429, 0x18441), (0x18433, 0x18441),
             (0x1843F, 0x18441), (0x18451, 0x18441)],
        69: [(0x184B2, 0x184B4)],
        70: [],
        71: [],
    }
    irq_arguments = {}
    for vector, routes in direct_irq_routes.items():
        arguments = []
        for immediate_pos, call_pos in routes:
            arguments.append(small_immediate(immediate_pos, 1))
            require(relative_target(call_pos, 3) == irq_mask_target,
                    "IRQ shared-mask call")
        irq_arguments[str(vector)] = sorted(arguments)
    require(irq_arguments == {
        "64": [0], "65": [6], "66": [7], "67": [1, 3, 5, 12],
        "69": [10], "70": [], "71": [],
    }, "IRQ shared-mask arguments")

    irq_mask_base = immediate_register(0x169F2)[1]
    require(irq_mask_base == 0x144C and image[0x169D8:0x169E9] ==
            b"\xfb\xe2\x4c\x14\x00\x00\x66\xef\x66\x05\x60\x1f\xfd\x22\xe5\x21\xfb" and
            image[0x16A0B:0x16A0E] == b"\xfb\xe6\xff" and
            image[0x16A0E:0x16A11] == b"\xfe\x26\x7e",
            "IRQ shared-mask writer")

    def model_irq_mask(initial, argument):
        require(len(initial) == 56 and 0 <= argument <= 13, "IRQ mask model input")
        result = bytearray(initial)
        if argument in (8, 10, 11):
            for offset in (32, 40, 44):
                result[offset:offset + 4] = bytes(4)
        else:
            result[:] = bytes(56)
        result[argument:argument + 4] = b"\xff" * 4
        return bytes(result)

    synthetic = bytes(range(56))
    modeled = [model_irq_mask(synthetic, argument) for argument in range(14)]
    require(all(len(row) == 56 for row in modeled) and
            all(row[arg:arg + 4] == b"\xff" * 4 for arg, row in enumerate(modeled)) and
            all(not any(modeled[arg][:arg] + modeled[arg][arg + 4:])
                for arg in range(14) if arg not in (8, 10, 11)),
            "IRQ shared-mask model")
    irq_shared_mask = {
        "target_offset": hex(irq_mask_target), "base": hex(irq_mask_base),
        "window_bytes": 56, "word_scan_count": 14,
        "argument_is_byte_displacement": True,
        "vector_possible_arguments": irq_arguments,
        "selective_clear_arguments": [8, 10, 11],
        "selective_clear_word_offsets": [32, 40, 44],
        "other_arguments_clear_full_window": True,
        "synthetic_prefill_cases": len(modeled),
    }

    # Bound each RIIC vector together with its contiguous local helpers, then
    # census immediate references to the official RIIC0 register window.
    riic_registers = {
        0x88300: "ICCR1", 0x88301: "ICCR2", 0x88304: "ICMR3",
        0x88305: "ICFER", 0x88307: "ICIER", 0x88309: "ICSR2",
        0x8830A: "TMOCNTL (16-bit access)", 0x88312: "ICDRT",
        0x88313: "ICDRR",
    }
    riic_regions = {
        248: (0x7B8D, 0x7CC8), 249: (0x7CC8, 0x7D29),
        247: (0x7D29, 0x7E95), 246: (0x7E95, 0x81BD),
    }
    expected_direct = {
        248: {0x88301: 2, 0x8830A: 2, 0x88312: 2},
        249: {0x88301: 1, 0x8830A: 1},
        247: {0x88301: 2, 0x88304: 3, 0x8830A: 4},
        246: {0x88300: 1, 0x88304: 1, 0x88305: 1, 0x88307: 7,
              0x88309: 4, 0x8830A: 6},
    }
    data_flow = {248: "writes ICDRT", 249: "reads ICDRR",
                 247: "reads ICDRR", 246: "status/event dispatch"}

    # One independently decoded data-register access in each data vector. The
    # receive register is reached both as ICMR3+15 and ICCR2+18.
    require(immediate_register(0x7BEC)[1] == 0x88312 and
            image[0x7BF4:0x7BF6] == b"\xc3\xef", "RIIC TXI data write")
    require(immediate_register(0x7CCC)[1] == 0x88301 and
            image[0x7CED:0x7CF1] == b"\xc5\x10\x12\x03" and
            0x88301 + image[0x7CEF] == 0x88313, "RIIC TEI data read")
    require(immediate_register(0x7DEF)[1] == 0x88304 and
            image[0x7E05:0x7E09] == b"\xc5\xe0\x0f\x03" and
            0x88304 + image[0x7E07] == 0x88313, "RIIC RXI data read")

    riic_flows = []
    for vector, (start, end) in riic_regions.items():
        direct = {}
        for pos in range(start, end - 4):
            if image[pos] == 0xfb and image[pos + 1] & 0xf == 0xe:
                address = u24(image, pos + 2)
                if address in riic_registers:
                    direct[address] = direct.get(address, 0) + 1
        require(direct == expected_direct[vector], "RIIC direct register census")
        riic_flows.append({
            "vector": vector, "source": vector_sources[vector],
            "handler_offset": hex(vectors[vector] - RX_BASE),
            "service_region": [hex(start), hex(end)],
            "direct_register_references": {
                riic_registers[address]: count for address, count in sorted(direct.items())
            },
            "confirmed_data_flow": data_flow[vector],
        })

    # EEI first gates three event paths on matching ICIER/ICSR2 bits.
    eei_pairs = []
    for bit, enable_pos, status_pos, enable_name, status_name in (
        (1, 0x7EAA, 0x7EAE, "ALIE", "AL"),
        (0, 0x7EBE, 0x7EC2, "TMOIE", "TMOF"),
        (4, 0x7EDA, 0x7EE4, "NAKIE", "NACKF"),
    ):
        require(image[enable_pos:enable_pos + 2] == bytes((0xf4, 0x10 | bit)) and
                image[status_pos:status_pos + 3] == bytes((0xf5, 0x10 | bit, 2)),
                "RIIC EEI enable/status pair")
        eei_pairs.append({"bit": bit, "enable": enable_name, "status": status_name})

    # Seven tiny API entries install function pointers in consecutive RAM
    # slots.  The bounded EEI dispatch below reaches six slots through three
    # event routes and four operation/state completion routes (one slot is
    # shared).  Slot 0x14f4 has no direct load in this bounded dispatch.
    callback_setters = ((0x7B21, 0x14E8), (0x7B2A, 0x14EC),
                        (0x7B33, 0x14F0), (0x7B3C, 0x14F4),
                        (0x7B45, 0x14F8), (0x7B4E, 0x14FC),
                        (0x7B57, 0x1500))
    for setter, slot in callback_setters:
        register, address = immediate_register(setter)
        require(register == 14 and address == slot and
                image[setter + 6:setter + 9] == b"\xe3\xe1\x02",
                "RIIC callback setter")

    callback_event_specs = (
        ("ALIE & AL", 0x14F8, 0x7EB6, 0x7ED6, None),
        ("TMOIE & TMOF", 0x14FC, 0x7ECA, 0x7ED6, None),
        ("NAKIE & NACKF", 0x1500, 0x7F05, 0x7F11, [12, 13]),
    )
    callback_events = []
    for predicate, slot, load_pos, call_pos, operation_codes in callback_event_specs:
        require(immediate_register(load_pos)[1] == slot and
                image[call_pos:call_pos + 2] in (b"\x7f\x11", b"\x7f\x12"),
                "RIIC event callback")
        callback_events.append({"predicate": predicate, "slot": hex(slot),
                                "operation_codes": operation_codes})
    require(image[0x7EF8:0x7F02] ==
            b"\x58\x22\x60\xc2\x5b\x22\x61\x12\x24\x3f",
            "RIIC NACK operation range")

    def compare_immediate(pos, register, value):
        if value <= 15:
            require(image[pos:pos + 2] == bytes((0x61, value << 4 | register)),
                    "RX short compare")
        else:
            require(image[pos:pos + 3] == bytes((0x75, 0x50 | register, value)),
                    "RX byte compare")

    completion_specs = (
        (22, 0x7F20, 20, [(16, 0x7F61), (20, 0x7F70)], 0x14EC, 0x7F84, 0x7F8F),
        (23, 0x7F29, 19, [(18, 0x7FA2), (19, 0x7FB1)], 0x14E8, 0x7FC8, 0x7FD3),
        (13, 0x7F32, 7, [(7, 0x800D)], 0x14F0, 0x801F, 0x8033),
        (12, 0x7F39, 11, [(11, 0x8067)], 0x14EC, 0x8082, 0x8095),
    )
    completion_routes = []
    for (operation, operation_pos, callback_state, state_specs,
         slot, load_pos, call_pos) in completion_specs:
        compare_immediate(operation_pos, 1, operation)
        for state, state_pos in state_specs:
            compare_immediate(state_pos, 2, state)
        require(immediate_register(load_pos)[1] == slot and
                image[call_pos:call_pos + 2] == b"\x7f\x1e",
                "RIIC completion callback")
        completion_routes.append({"operation_code": operation,
                                  "callback_state": callback_state,
                                  "accepted_or_transition_states":
                                      [state for state, _ in state_specs],
                                  "slot": hex(slot)})

    bounded_slot_loads = {slot: 0 for _, slot in callback_setters}
    for pos in range(0x7E95, 0x80B8 - 5):
        if image[pos] == 0xfb and image[pos + 1] & 0xf == 2:
            address = int.from_bytes(image[pos + 2:pos + 6], "little")
            if address in bounded_slot_loads:
                bounded_slot_loads[address] += 1
    require(bounded_slot_loads == {0x14E8: 1, 0x14EC: 2, 0x14F0: 1, 0x14F4: 0,
                                   0x14F8: 1, 0x14FC: 1, 0x1500: 1},
            "RIIC bounded callback load census")
    setter_references = {}
    for setter, _ in callback_setters:
        absolute = RX_BASE + setter
        pointer_occurrences = image.count(absolute.to_bytes(4, "little"))
        relative_calls = 0
        for pos in range(len(image) - 3):
            if image[pos] == 0x05 and relative_target(pos, 3) == setter:
                relative_calls += 1
            elif image[pos] == 0x39 and relative_target(pos, 2) == setter:
                relative_calls += 1
        setter_references[hex(setter)] = {
            "exact_32bit_pointer_literals": pointer_occurrences,
            "bsr_a_or_bsr_w_shaped_calls": relative_calls,
        }
    require(all(row == {"exact_32bit_pointer_literals": 0,
                        "bsr_a_or_bsr_w_shaped_calls": 0}
                for row in setter_references.values()),
            "RIIC callback setter reference census")
    riic_callbacks = {
        "state_record_base": "0x11e4",
        "setter_slots": [hex(slot) for _, slot in callback_setters],
        "event_routes": callback_events,
        "completion_routes": completion_routes,
        "bounded_eei_dispatch": ["0x7e95", "0x80b8"],
        "direct_slot_load_counts": {hex(slot): count
                                    for slot, count in bounded_slot_loads.items()},
        "slot_without_direct_load_in_bounded_dispatch": "0x14f4",
        "setter_direct_reference_census": setter_references,
    }

    # All six mirror/shutter labels feed the same BSR.A target.  The target is
    # shared much more widely: a bounded backward scan finds an immediate R1
    # pointer to printable NUL-terminated text at 160 of its 220 BSR.A-shaped
    # references (150 distinct literals).  This supports a diagnostic-text
    # sink classification, not a timer-API classification.
    text_sink = 0xB27B
    sink_calls = []
    for pc in range(len(image)-3):
        displacement = int.from_bytes(image[pc+1:pc+4], "little", signed=True)
        if image[pc] == 0x05 and pc + displacement == text_sink:
            sink_calls.append(pc)
    printable_routes = []
    for pc in sink_calls:
        candidates = [pos for pos in range(max(0, pc-16), pc-5)
                      if image[pos:pos+2] == b"\xfb\x12"]
        if not candidates:
            continue
        pointer_instruction = candidates[-1]
        text_offset = u32(image, pointer_instruction+2) - RX_BASE
        if not 0 <= text_offset < len(image):
            continue
        end = image.find(b"\0", text_offset, min(len(image), text_offset+160))
        text = image[text_offset:end] if end >= 0 else b""
        if text and all(32 <= byte < 127 or byte in (9, 10, 13) for byte in text):
            printable_routes.append((pc, text_offset))
    require(len(sink_calls) == 220 and len(printable_routes) == 160 and
            len({offset for _, offset in printable_routes}) == 150, "CPU text sink census")

    # The common sink appends into a 256-byte RAM line buffer and calls the
    # downstream sender on CR/LF or overflow. The sender drains pending SCI1
    # TXI/TEI requests, prepares a DTC descriptor and enables SCI1 transmission.
    sink_cursor = immediate_register(0xB27F)[1]
    sink_buffer = immediate_register(0xB285)[1]
    require(sink_cursor == 0x2C3 and sink_buffer == 0x1C2 and
            relative_target(0xB2D5, 3) == 0x717D, "diagnostic line staging")
    require(immediate_register(0x718B)[1] == 0x156 and
            immediate_register(0x7191)[1] == 0x870DC and
            relative_target(0x71A4, 2) == 0x6FE2 and
            relative_target(0x71A7, 2) == 0x6FFD and
            immediate_register(0x71E4)[1] == 0x82400 and
            immediate_register(0x71EE)[1] == 0x1490 and
            immediate_register(0x71FB)[1] == 0x8A022,
            "diagnostic SCI1 sender")
    labels = {}
    message_checks = {
        "Shutter Charge Timer": ("failure", "94ab7ea6848721b3b3e7f61bcf0e6d668d9b6a8b0fbe6febad2ee5c04a542fdf"),
        "Mirror Up Timer": ("failure", "d5892f31bc4b224cee79beccc461a0e46e25b5c7f76548f33dbbeda59fb706a3"),
        "Mirror Down Timer": ("failure", "4a508f09867937868f0cc9e8179873c3b13c233812c0de11dfc556e60e169945"),
        "Mirror Shutter Initialize": ("initialization", "d569fd51e069d86ab37054a8d5bbe558197b424b07ef681d039fd35fa73e126a"),
        "Mirror Initialize": ("initialization", "4b1480b7dffb08dc5956482b97a4618531b2e8d5d0b22a94c2e82638d2ee4e11"),
        "Shutter Initialize": ("initialization", "4820d55ee80e3e3e4eb5c8d6847b288c6828ec0d020325866da14a5146efd5a0"),
    }
    for pos, label, sink_call in (
        (0x1163, "KB582CPU project RX113", None),
        (0x3A0B, "Shutter Charge Timer", 0x3A14),
        (0x5264, "Mirror Up Timer", 0x526A),
        (0x5B94, "Mirror Down Timer", 0x5B9A),
        (0xA3E9, "Mirror Shutter Initialize", 0xA3ED),
        (0xA407, "Mirror Initialize", 0xA40B),
        (0xA41C, "Shutter Initialize", 0xA420),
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
        if sink_call is not None:
            require(sink_call in sink_calls and (sink_call, off) in printable_routes,
                    "mirror/shutter text route")
            text_end = image.find(b"\0", off, min(len(image), off+160))
            message = image[off:text_end]
            message_class, message_sha256 = message_checks[label]
            require(sha256(message).hexdigest() == message_sha256,
                    "mirror/shutter diagnostic identity")
            labels[label]["common_text_sink_call"] = hex(sink_call)
            labels[label]["diagnostic_class"] = message_class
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
                "complex_vectors": complex_vectors,
                "external_irq0_to_irq7": {
                    "vector_range": [64, 71],
                    "nontrivial": [64, 65, 66, 67, 69, 70, 71],
                    "immediate_rte": [68],
                    "gate_flow": irq_gate_flow,
                    "shared_mask_route": irq_shared_mask,
                },
                "riic0_flows": riic_flows,
                "riic0_eei_enable_status_pairs": eei_pairs,
                "riic0_callbacks": riic_callbacks,
            },
            "common_text_sink_candidate": {
                "target_offset": hex(text_sink),
                "bsr_a_shaped_references": len(sink_calls),
                "nearby_printable_routes": len(printable_routes),
                "distinct_nearby_printable_literals": len(
                    {offset for _, offset in printable_routes}),
                "mirror_shutter_labels_routed": 6,
                "classification": "SCI1 diagnostic line staging",
                "line_buffer": {"base": hex(sink_buffer), "cursor": hex(sink_cursor),
                                "capacity": 256, "flush_target": "0x717d"},
                "sender": {"pending_requests": ["IR220 (SCI1 TXI1)",
                                                  "IR221 (SCI1 TEI1)"],
                           "dtc_control": "0x82400", "dtc_descriptor": "0x1490",
                           "sci1_control": "0x8a022"},
            },
            "pointer_checks": labels, "zero_run": {"start": "0x1a102", "end_exclusive": "0x1ff80"},
            "references": {
                "hardware": "https://www.renesas.com/en/document/man/rx113-group-user-s-manual-hardware#page=80",
                "instruction_set": "https://www.renesas.com/en/document/mas/rx-family-rxv1-instruction-set-architecture-users-manual-software-rev130#page=184",
                "compiler_interrupts": "https://tool-support.renesas.com/autoupdate/support/onlinehelp/csp/V8.08.00/CS%2B.chm/Compiler-CCRX.chm/Output/ccrx04c0204y.html",
                "irq_vectors": "https://www.renesas.com/en/document/apn/rx-family-irq-module-using-firmware-integration-technology#page=8",
                "cmt_vectors": "https://www.renesas.com/en/document/apn/rx-family-cmt-module-using-firmware-integration-technology#page=7",
                "usb_vectors": "https://www.renesas.com/en/document/apn/rx-family-usb-host-communications-device-class-driver-usb-mini-firmware-using-firmware-integration#page=5",
                "rtc_vectors": "https://www.renesas.com/en/document/apn/rx-family-rtc-module-using-firmware-integration-technology#page=6",
                "sci_vectors": "https://www.renesas.com/en/document/apn/rx-family-sci-module-using-firmware-integration-technology#page=9",
                "riic_vectors": "https://www.renesas.com/en/document/apn/rx-family-i2c-bus-interfaceriic-module-using-firmware-integration-technology#page=24",
                "register_addresses": "https://www.renesas.com/en/document/dst/rx113-group-datasheet-rev120#page=38",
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

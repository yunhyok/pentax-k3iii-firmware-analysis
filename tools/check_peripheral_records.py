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

    # CMT0 is configured from a 32 MHz constant with CKS=0, CMIE=1,
    # CMCNT=0 and CMCOR=(32000000 >> 3)/1000-1.  Official RX113 register
    # names identify the resulting addresses; the arithmetic and state writes
    # below are decoded from this image without assuming a camera function.
    cmt_registers = {
        0x88000: "CMSTR0", 0x88002: "CMT0.CMCR",
        0x88004: "CMT0.CMCNT", 0x88006: "CMT0.CMCOR",
    }
    require(immediate_register(0x81ED)[1] == 0x88000 and
            immediate_register(0x8202)[1] == 0x8701C and
            immediate_register(0x823C)[1] == 0x88002 and
            immediate_register(0x8243)[1] == 0x1E84800,
            "CMT0 setup constants")
    require(memory_bit(0x821C, 0x8202) == (0x87203, 4, "clear") and
            memory_bit(0x826C, 0x8202) == (0x8701C, 0, "clear") and
            memory_bit(0x826E, 0x8202) == (0x87203, 4, "set") and
            image[0x8280:0x8286] == b"\xdc\x5e\x78\x0e\xd3\x5e",
            "CMT0 ICU and start gates")
    require(image[0x8249:0x8256] ==
            b"\x77\x2e\xfc\xff\x00\xd3\x2e\xdc\x2e\x78\x6e\xd3\x2e" and
            image[0x8256:0x8258] == b"\x90\x29" and
            image[0x8258:0x826C] ==
            b"\x5c\x2e\x64\x3e\x6c\x1e\x62\x3e\xfd\x60\xe3"
            b"\xfd\x78\x83\xe8\x03\x60\x13\x90\xa3",
            "CMT0 period calculation")
    cmt_clock = 0x1E84800
    cmt_cks = 0
    cmt_divisor = 1 << (2 * cmt_cks + 3)
    cmt_tick_hz = 1000
    cmt_compare = (cmt_clock // cmt_divisor // cmt_tick_hz) - 1
    require((cmt_clock, cmt_divisor, cmt_compare) == (32000000, 8, 3999),
            "CMT0 compare arithmetic")

    cmt_tick_base = immediate_register(0x8287)[1]
    cmt_rom_delta_address = immediate_register(0x8291)[1]
    cmt_accumulator_base = immediate_register(0x82A3)[1]
    cmt_flag = immediate_register(0x82B1)[1]
    cmt_rom_delta = u32(image, cmt_rom_delta_address - RX_BASE)
    require((cmt_tick_base, cmt_rom_delta_address, cmt_rom_delta,
             cmt_accumulator_base, cmt_flag) ==
            (0x1504, 0xFFFE0A14, 0x10001, 0x1350, 0x150C) and
            image[0x828D:0x82A3] ==
            b"\xa8\x1a\xec\x1e\xfb\xf2\x14\x0a\xfe\xff\x62\x1e"
            b"\xfd\x74\x22\x00\xec\xff\xa0\x1a\xe3\x1e" and
            image[0x82A9:0x82BF] ==
            b"\xef\xf5\x06\x88\xe5\xfd\x22\xe5\xfb\x42\x0c\x15\x00\x00"
            b"\x06\x88\xef\xf8\x46\xff\xe3\xef",
            "CMT0 service state writes")

    def model_cmt0_tick(low, high, accumulator0, accumulator1):
        total = ((high & 0xffffffff) << 32) | (low & 0xffffffff)
        total = (total + 1) & 0xffffffffffffffff
        return {
            "counter_low": total & 0xffffffff,
            "counter_high": total >> 32,
            "accumulator0": (accumulator0 + cmt_rom_delta) & 0xffffffff,
            "accumulator1": (accumulator1 + cmt_rom_delta) & 0xffffffff,
            "pending_flag": 0xffffffff,
        }

    cmt_model_inputs = (
        (0, 0, 0, 0),
        (0xffffffff, 0, 0xffffffff, 0),
        (0xffffffff, 0xffffffff, 0, 0xffffffff),
        (0xfffffffe, 0x12345678, 0x89abcdef, 0x76543210),
    )
    cmt_model_results = [model_cmt0_tick(*case) for case in cmt_model_inputs]
    require([(row["counter_low"], row["counter_high"])
             for row in cmt_model_results] ==
            [(1, 0), (0, 1), (0, 0), (0xffffffff, 0x12345678)] and
            [(row["accumulator0"], row["accumulator1"])
             for row in cmt_model_results] ==
            [(0x10001, 0x10001), (0x10000, 0x10001),
             (0x10001, 0x10000), (0x89accdf0, 0x76553211)] and
            all(row["pending_flag"] == 0xffffffff for row in cmt_model_results),
            "CMT0 wrap model")

    cmt_callback_dispatch = []
    for channel, vector, target, load_pos, displacement, operand in (
        (2, 30, 0x8683, 0x8683, 8, 0x91),
        (3, 31, 0x8693, 0x8693, 12, 0x99),
    ):
        register, base = immediate_register(load_pos)
        require(register == 1 and base == 0x1510 and
                image[load_pos + 6:load_pos + 8] == bytes((0xA8, operand)) and
                image[target + 8:target + 16] == b"\x61\x01\x21\x03\x02\x7f\x11\x02",
                "CMT callback dispatch")
        cmt_callback_dispatch.append({
            "channel": channel, "vector": vector,
            "target_offset": hex(target), "slot": hex(base + displacement),
            "null_checked": True,
        })

    # Four 48-byte descriptors bind channels 0..3 to their register sets.
    # The only direct call to the generic callback setter is inside the CMT2
    # configuration routine.  CMT3 has a separate synchronous polling path.
    expected_cmt_descriptors = (
        (0, 0x88000, 1, 0x88002, 0x88004, 0x88006,
         0x80010, 0x8000, 0x8701C, 0x87203, 0x10, 0x87304),
        (1, 0x88000, 2, 0x88008, 0x8800A, 0x8800C,
         0x80010, 0x8000, 0x8701D, 0x87203, 0x20, 0x87305),
        (2, 0x88010, 1, 0x88012, 0x88014, 0x88016,
         0x80010, 0x4000, 0x8701E, 0x87203, 0x40, 0x87306),
        (3, 0x88010, 2, 0x88018, 0x8801A, 0x8801C,
         0x80010, 0x4000, 0x8701F, 0x87203, 0x80, 0x87307),
    )
    actual_cmt_descriptors = tuple(unpack_from("<12I", image, 0x210 + 48 * channel)
                                   for channel in range(4))
    require(actual_cmt_descriptors == expected_cmt_descriptors,
            "CMT descriptor table")
    cmt_descriptor_table = [{
        "descriptor_offset": hex(0x210 + 48 * channel),
        "channel": row[0], "CMSTR": hex(row[1]), "start_mask": hex(row[2]),
        "CMCR": hex(row[3]), "CMCNT": hex(row[4]), "CMCOR": hex(row[5]),
        "IR": hex(row[8]), "IER": hex(row[9]), "IER_mask": hex(row[10]),
        "IPR": hex(row[11]),
    } for channel, row in enumerate(actual_cmt_descriptors)]
    cmt_descriptor = actual_cmt_descriptors[2]
    cmt_configuration_entry = 0xC9B3
    cmt_setter = 0x8657
    require(immediate_register(0xC9B5) == (8, RX_BASE + 0x210) and
            relative_target(0xC9F6, 3) == cmt_setter and
            image[0xC9E2:0xC9E4] == b"\x66\xd2" and
            relative_target(0xC9C8, 3) == 0x85DE and
            relative_target(0xC9D0, 3) == 0x8606 and
            relative_target(0xC9D8, 3) == 0x85FC and
            relative_target(0xC9DE, 3) == 0x8633 and
            relative_target(0xC9E6, 3) == 0x864C and
            relative_target(0xC9EE, 3) == 0x8639,
            "CMT2 descriptor configuration")

    def direct_relative_census(target):
        hits = []
        for pos in range(len(image) - 3):
            if image[pos] == 0x05 and relative_target(pos, 3) == target:
                hits.append((pos, "BSR.A"))
            elif image[pos] in (0x38, 0x39):
                displacement = int.from_bytes(image[pos + 1:pos + 3],
                                              "little", signed=True)
                if pos + displacement == target:
                    hits.append((pos, "BRA.W" if image[pos] == 0x38 else "BSR.W"))
        return hits

    cmt_configuration_calls = direct_relative_census(cmt_configuration_entry)
    cmt_setter_calls = direct_relative_census(cmt_setter)
    require(cmt_configuration_calls == [
        (0xD31F, "BSR.W"), (0xD340, "BSR.W"), (0xD42D, "BSR.W"),
        (0xD495, "BRA.W"), (0xD4AD, "BSR.W"), (0xD4C2, "BRA.W"),
        (0xD601, "BSR.W"), (0xD612, "BSR.W"), (0xD84E, "BSR.W"),
        (0xDA15, "BSR.W"), (0xDB04, "BSR.W"), (0xDC27, "BSR.W"),
        (0xDCC7, "BSR.W"),
    ] and cmt_setter_calls == [(0xC9F6, "BSR.A")],
            "CMT direct registration census")

    # CMT1 uses a fixed CKS=0, CMCOR=399 setup.  The caller's Boolean
    # argument controls both CMIE and IER03 bit 5 before CMSTR0 bit 1 starts
    # the channel.  Its interrupt service dispatches every byte state 0..10;
    # each successful state branch reaches the same stop/disable helper once.
    cmt1_setup_entry = 0x12EC1
    cmt1_service_entry = 0x12FC9
    cmt1_stop_entry = 0x12F0D
    cmt1_setup_calls = direct_relative_census(cmt1_setup_entry)
    require(cmt1_setup_calls == [
        (0x3021, "BSR.A"), (0x31C6, "BSR.A"), (0x32B2, "BSR.A"),
        (0x4F36, "BSR.A"), (0x511B, "BSR.A"), (0x51DE, "BSR.A"),
    ] and image[0x12EC1:0x12EC6] == b"\xfb\x2e\x08\x80\x08" and
            image[0x12EE0:0x12EE8] == b"\x3d\x21\x00\xf9\x29\x02\x8f\x01" and
            immediate_register(0x12EE8) == (14, 0x8701D) and
            image[0x12F01:0x12F0D] ==
            b"\xfb\xee\x00\x80\x08\xdc\xef\x78\x1f\xd3\xef\x02",
            "CMT1 setup and callers")

    cmt1_state_compares = (
        (0, 0x12FD3), (1, 0x13061), (2, 0x1312C), (3, 0x1316B),
        (4, 0x131C2), (5, 0x13201), (9, 0x1324C), (10, 0x13294),
        (6, 0x132DC), (7, 0x1331C), (8, 0x13354),
    )
    cmt1_stop_calls = (
        (0, 0x1301D), (1, 0x13094), (2, 0x13141), (3, 0x13180),
        (4, 0x131D7), (5, 0x13216), (9, 0x13272), (10, 0x132BA),
        (6, 0x132F0), (7, 0x1332A), (8, 0x1336A),
    )
    require(all(image[pos:pos + 2] == bytes((0x61, state << 4 | 0x0E))
                for state, pos in cmt1_state_compares) and
            all(relative_target(pos, 2) == cmt1_stop_entry
                for _, pos in cmt1_stop_calls) and
            sorted(state for state, _ in cmt1_state_compares) == list(range(11)),
            "CMT1 state dispatch and common stop calls")
    require(immediate_register(0x133AD) == (14, 0x742) and
            immediate_register(0x133B5) == (5, 0x744) and
            image[0x133B3:0x133C6] ==
            b"\xdc\xef\xfb\x52\x44\x07\x00\x00\x62\x1f\xd3\xef"
            b"\xf8\x59\xff\xff\x3f\x6d\x08",
            "CMT1 unconditional exit bookkeeping")

    def model_cmt1_supervisor_state(first, second):
        return {(1, 1): 0, (2, 2): 1, (1, 2): 9,
                (2, 1): 10, (255, 255): 8}.get((first, second))

    cmt1_selector_inputs = ((1, 1), (2, 2), (1, 2), (2, 1),
                            (255, 255), (0, 0), (1, 255))
    cmt1_selector_results = [model_cmt1_supervisor_state(*case)
                             for case in cmt1_selector_inputs]
    require(cmt1_selector_results == [0, 1, 9, 10, 8, None, None] and
            immediate_register(0xA33F) == (12, 0x2CB) and
            image[0xA34E:0xA359] == b"\x05\x03\xaa\xff\x05\xc8\x8a\xff\xf8\xc4\x00" and
            image[0xA370:0xA37B] == b"\x05\xec\xab\xff\x05\xd3\x8c\xff\xf8\xc4\x01" and
            image[0xA389:0xA394] == b"\x05\xc8\xa9\xff\x05\xba\x8c\xff\xf8\xc4\x09" and
            image[0xA3A2:0xA3AD] == b"\x05\xba\xab\xff\x05\x74\x8a\xff\xf8\xc4\x0a" and
            image[0xA3F1:0xA3FE] ==
            b"\x05\x50\xad\xff\x05\x2e\x8e\xff\xf0\xb0\xf8\xc4\x08",
            "CMT1 supervisor selector")

    # All immediate loads of the 0x2cb state byte divide into ten producer
    # contexts and five readers.  Fourteen literal byte stores cover every
    # state 0..10; state 8 has the supervisor route plus three safety routes.
    cmt1_state_pointer_loads = []
    for pos in range(len(image) - 6):
        if (image[pos] == 0xFB and
                image[pos + 2:pos + 6] == (0x2CB).to_bytes(4, "little")):
            cmt1_state_pointer_loads.append(pos)
    cmt1_state_writer_sites = {
        0: (0xA356,), 1: (0xA378,), 2: (0x4E40,), 3: (0x5071,),
        4: (0x2F02,), 5: (0x3156,), 6: (0x51CF,), 7: (0x32A3,),
        8: (0xA3FB, 0x1310B, 0x133ED, 0x13418),
        9: (0xA391,), 10: (0xA3AA,),
    }
    cmt1_state_writer_registers = {
        0xA356: 12, 0xA378: 12, 0x4E40: 14, 0x5071: 15,
        0x2F02: 14, 0x3156: 14, 0x51CF: 14, 0x32A3: 14,
        0xA3FB: 12, 0x1310B: 14, 0x133ED: 14, 0x13418: 14,
        0xA391: 12, 0xA3AA: 12,
    }
    require(cmt1_state_pointer_loads == [
        0x2EFC, 0x3150, 0x3297, 0x3CF0, 0x4CB6,
        0x4E3A, 0x506B, 0x51C3, 0x5EDD, 0x6E3C,
        0xA33F, 0x12FC9, 0x13105, 0x133E7, 0x13412,
    ] and
            all(image[pos:pos + 3] ==
                bytes((0xF8, register << 4 | 4, state))
                for state, positions in cmt1_state_writer_sites.items()
                for pos in positions
                for register in (cmt1_state_writer_registers[pos],)) and
            sorted(cmt1_state_writer_sites) == list(range(11)),
            "CMT1 direct state producer census")
    require(immediate_register(0xA3E7) == (1, RX_BASE + 0x187D2) and
            immediate_register(0xA405) == (1, RX_BASE + 0x187EE) and
            immediate_register(0xA41A) == (1, RX_BASE + 0x18802) and
            relative_target(0xA3F1, 3) == 0x5141 and
            relative_target(0xA40F, 3) == 0x5141 and
            relative_target(0xA3F5, 3) == 0x3223 and
            relative_target(0xA424, 3) == 0x3223,
            "CMT1 selector diagnostic roles")

    # Selector code 1 waits for the corresponding terminal-status byte to
    # become 1, while code 2 waits for it to become 0.  This holds for all
    # four paired states and both single-selector state pairs.  It is a
    # software-level endpoint convention, not a physical position name.
    cmt1_terminal_status_checks = {
        0: (("mirror", 0x1300F, 1), ("shutter", 0x13016, 1)),
        1: (("mirror", 0x13086, 0), ("shutter", 0x1308D, 0)),
        2: (("mirror", 0x1313A, 1),),
        3: (("mirror", 0x13179, 0),),
        4: (("shutter", 0x131D0, 1),),
        5: (("shutter", 0x1320F, 0),),
        9: (("mirror", 0x13264, 1), ("shutter", 0x1326B, 0)),
        10: (("mirror", 0x132AC, 0), ("shutter", 0x132B3, 1)),
    }
    for checks in cmt1_terminal_status_checks.values():
        for selector, pos, expected in checks:
            register = 12 if selector == "mirror" else 11
            require(image[pos:pos + 4] ==
                    bytes((0x58, register << 4 | 0x0E,
                           0x61, expected << 4 | 0x0E)),
                    "CMT1 terminal-status check")
    cmt1_single_route_calls = {
        ("mirror", 1): (0xA3B3, 0x4D51, 2),
        ("mirror", 2): (0xA3BC, 0x4F5C, 3),
        ("shutter", 1): (0xA3C8, 0x2E1A, 4),
        ("shutter", 2): (0xA3D1, 0x3047, 5),
    }
    require(all(relative_target(call, 3) == target
                for call, target, _ in cmt1_single_route_calls.values()),
            "CMT1 single-selector routes")

    # Every successful state path stops CMT1, clears bit 7 of the shared byte
    # at 0x1344, and calls the same refresh helper.  The two 16-bit scratch
    # fields and two 32-bit success counters then split into mirror-bound and
    # shutter-bound groups.  The static path matrix is checked against the raw
    # RX opcodes and a separate modulo-2^32 counter model.
    cmt1_normalize_sites = {
        0: (0x13020, 0x13031, 0x13037, 0x13039, 14),
        1: (0x130CF, 0x130DA, 0x130E6, 0x130E8, 5),
        2: (0x13144, 0x1314C, 0x13152, 0x13154, 14),
        3: (0x13193, 0x131A0, 0x131AC, 0x131AE, 5),
        4: (0x131DA, 0x131E2, 0x131E8, 0x131EA, 14),
        5: (0x13229, 0x13236, 0x13244, 0x13246, 5),
        9: (0x13275, 0x13286, 0x1328C, 0x1328E, 14),
        10: (0x132BD, 0x132CE, 0x132D4, 0x132D6, 14),
        6: (0x132F3, 0x132FB, 0x13301, 0x13303, 14),
        7: (0x1332D, 0x13335, 0x1333B, 0x1333D, 14),
        8: (0x1336D, 0x1337E, 0x13384, 0x13386, 14),
    }
    for load, mask, store, call, register in cmt1_normalize_sites.values():
        require(image[load:load + 2] == bytes((0x58, 0xA0 | register)) and
                image[mask:mask + 3] == bytes((0x75, 0x20 | register, 0x7F)) and
                image[store:store + 2] == bytes((0xC3, 0xA0 | register)) and
                relative_target(call, 2) == 0x13EDA,
                "CMT1 common successful-state normalization")

    cmt1_zero_load_sites = {
        0: ((0x13022, 0x85E, 0x13028), (0x1302B, 0x8B6, 0x13034)),
        1: ((0x13099, 0x85E, 0x1309F), (0x130A2, 0x8B6, 0x130A8)),
        2: ((0x13146, 0x8B6, 0x1314F),),
        3: ((0x13183, 0x8B6, 0x13189),),
        4: ((0x131DC, 0x85E, 0x131E5),),
        5: ((0x13219, 0x85E, 0x1321F),),
        6: ((0x132F5, 0x8B6, 0x132FE),),
        7: ((0x1332F, 0x85E, 0x13338),),
        8: ((0x1336F, 0x85E, 0x13375), (0x13378, 0x8B6, 0x13381)),
        9: ((0x13277, 0x85E, 0x1327D), (0x13280, 0x8B6, 0x13289)),
        10: ((0x132BF, 0x85E, 0x132C5), (0x132C8, 0x8B6, 0x132D1)),
    }
    for sites in cmt1_zero_load_sites.values():
        for pos, address, store in sites:
            register, actual = immediate_register(pos)
            require(actual == address and
                    image[store:store + 3] ==
                    bytes((0xF8, register << 4 | 5, 0)),
                    "CMT1 successful-state 16-bit reset")

    cmt1_counter_fields = {
        0: (0x135C, 0x1360), 1: (), 2: (0x135C,), 3: (),
        4: (0x1360,), 5: (), 6: (0x135C,), 7: (0x1360,),
        8: (0x135C, 0x1360), 9: (0x135C,), 10: (0x1360,),
    }
    require(image[0x13052:0x1305E] ==
            b"\xec\x9e\xec\x8f\x62\x1e\x62\x1f\xe3\x9e\xe3\x8f" and
            image[0x13162:0x13168] == b"\xec\x9e\x62\x1e\xe3\x9e" and
            image[0x131F8:0x131FE] == b"\xec\x8e\x62\x1e\xe3\x8e" and
            image[0x13306:0x1330E] == b"\xec\x9e\x62\x1e\xf4\xd5\xe3\x9e" and
            image[0x13340:0x13348] == b"\xec\x8e\x62\x1e\xf4\xd4\xe3\x8e" and
            image[0x13389:0x13397] ==
            b"\xec\x9e\xec\x8f\x62\x1e\x62\x1f\xf4\xd4\xe3\x9e\xe3\x8f" and
            image[0x13291] == 0x38 and
            0x13291 + int.from_bytes(image[0x13292:0x13294], "little", signed=True) == 0x13162 and
            image[0x132D9] == 0x38 and
            0x132D9 + int.from_bytes(image[0x132DA:0x132DC], "little", signed=True) == 0x131F8,
            "CMT1 success-counter paths")

    def model_cmt1_success_counters(state, mirror, shutter):
        fields = cmt1_counter_fields[state]
        return ((mirror + (0x135C in fields)) & 0xFFFFFFFF,
                (shutter + (0x1360 in fields)) & 0xFFFFFFFF)

    cmt1_counter_seeds = ((0, 0), (0xFFFFFFFF, 0), (0, 0xFFFFFFFF))
    cmt1_counter_models = {
        state: [model_cmt1_success_counters(state, *seed)
                for seed in cmt1_counter_seeds]
        for state in range(11)
    }
    require(cmt1_counter_models[0][1] == (0, 1) and
            cmt1_counter_models[8][2] == (1, 0) and
            cmt1_counter_models[1][0] == (0, 0) and
            cmt1_counter_models[3][0] == (0, 0) and
            cmt1_counter_models[5][0] == (0, 0),
            "CMT1 success-counter model")

    # The all-code-2 state writes both indexed correction words; the
    # mirror-only and shutter-only code-2 states write their respective word.
    # Arithmetic is recorded modulo 16 bits, avoiding an unsupported unit or
    # signedness claim for the source values.
    require(image[0x130AB:0x130C8] ==
            bytes.fromhex("fb6e068808dc65fb626e080000dc7e0648657e15"
                          "fb62a60f0000fe1e65") and
            image[0x130C8:0x130E6] ==
            bytes.fromhex("fbee868708dcee58a5fb62c208000006406e75257f"
                          "fb62c60d0000fe1f6e") and
            image[0x1318C:0x131AC] ==
            bytes.fromhex("fb7e868708dc7f58a5fb72c2080000dc6e06407f"
                          "75257ffb72c60d0000fe1e7f") and
            image[0x13222:0x13244] ==
            bytes.fromhex("fb8e068808dc8f58a5fb826e080000dc7e06488f"
                          "75257f7e1ffb82a60f0000fe1e8f"),
            "CMT1 code-2 correction paths")

    def model_cmt1_code2_corrections(raw_mirror, mirror_offset,
                                     raw_shutter, shutter_offset):
        return ((raw_mirror - mirror_offset) & 0xFFFF,
                (-(raw_shutter + shutter_offset)) & 0xFFFF)

    cmt1_correction_inputs = (
        (0, 0, 0, 0), (0xFFFF, 1, 0xFFFF, 1),
        (0x7FFF, 0x8000, 0x8000, 0x7FFF),
        (0x8000, 0x7FFF, 0x7FFF, 0x8000),
        (0x1234, 0xABCD, 0x4321, 0xDCBA),
    )
    cmt1_correction_models = [model_cmt1_code2_corrections(*case)
                              for case in cmt1_correction_inputs]
    require(cmt1_correction_models[:4] == [
        (0, 0), (0xFFFE, 0), (0xFFFF, 1), (1, 1),
    ], "CMT1 code-2 correction model")
    cmt1_service = {
        "vector": 29, "target_offset": hex(cmt1_service_entry),
        "classification": "complete byte-state dispatch with gated work",
        "state_byte": "0x2cb", "handled_states": list(range(11)),
        "common_stop_helper": hex(cmt1_stop_entry),
        "successful_state_stop_call_sites": {
            str(state): hex(pos) for state, pos in cmt1_stop_calls
        },
        "unconditional_exit": {
            "invocation_counter_u16": "0x742", "counter_increment": 1,
            "marker_u16": "0x744", "marker_value": "0xffff",
        },
        "setup": {
            "entry_offset": hex(cmt1_setup_entry), "descriptor_channel": 1,
            "clock_divisor": 8, "compare_value": 399, "counter_initial": 0,
            "request_register": "IR029", "interrupt_enable_register": "IER03",
            "interrupt_enable_bit": 5, "interrupt_gate_from_argument": True,
            "count_start_register": "CMSTR0", "count_start_bit": 1,
            "direct_call_sites": [hex(pos) for pos, _ in cmt1_setup_calls],
        },
        "supervisor_selector": {
            "entry_offset": "0xa33f",
            "first_byte_role": "mirror selector (diagnostic-bound)",
            "second_byte_role": "shutter selector (diagnostic-bound)",
            "recognized_pairs": [
                {"input": list(case), "state": result}
                for case, result in zip(cmt1_selector_inputs,
                                        cmt1_selector_results)
                if result is not None
            ],
            "synthetic_cases": len(cmt1_selector_inputs),
            "code_semantics": {
                "1": {"expected_terminal_status": 1,
                      "single_states": {"mirror": 2, "shutter": 4},
                      "paired_states": [0, 9]},
                "2": {"expected_terminal_status": 0,
                      "single_states": {"mirror": 3, "shutter": 5},
                      "paired_states": [1, 10]},
                "255": "initialize",
                "physical_endpoint_names_confirmed": False,
            },
        },
        "direct_state_producer_census": {
            "immediate_state_pointer_loads": len(cmt1_state_pointer_loads),
            "producer_contexts": 10, "reader_contexts": 5,
            "literal_state_writes": sum(len(v) for v in
                                        cmt1_state_writer_sites.values()),
            "writer_sites_by_state": {
                str(state): [hex(pos) for pos in positions]
                for state, positions in cmt1_state_writer_sites.items()
            },
            "selector_groups": {
                "combined_mirror_shutter": [0, 1, 9, 10],
                "mirror_only": [2, 3], "shutter_only": [4, 5],
                "mirror_initialize": [6], "shutter_initialize": [7],
                "combined_initialize_or_safety": [8],
            },
            "computed_or_indirect_writes_excluded": False,
        },
        "successful_state_bookkeeping": {
            "common": {
                "normalize_byte": "0x1344 & 0x7f",
                "refresh_helper": "0x13eda",
                "states": list(range(11)),
            },
            "mirror_bound_u16_reset": "0x8b6",
            "shutter_bound_u16_reset": "0x85e",
            "zeroed_u16_by_state": {
                str(state): [hex(address) for _, address, _ in sites]
                for state, sites in cmt1_zero_load_sites.items()
            },
            "mirror_bound_u32_counter": "0x135c",
            "shutter_bound_u32_counter": "0x1360",
            "incremented_u32_by_state": {
                str(state): [hex(address) for address in cmt1_counter_fields[state]]
                for state in range(11)
            },
            "counter_groups": {
                "both": [0, 8], "mirror_only": [2, 6, 9],
                "shutter_only": [4, 7, 10], "neither": [1, 3, 5],
            },
            "synthetic_counter_cases": len(cmt1_counter_models) * len(cmt1_counter_seeds),
            "counter_width_bits": 32,
        },
        "code_2_corrections": {
            "mirror_bound": {
                "states": [1, 3],
                "destination": "word(0x8b2) + 0xdc6",
                "value": "low16(word(0x88786) - word(0x8c2))",
            },
            "shutter_bound": {
                "states": [1, 5],
                "destination": "word(0x85a) + 0xfa6",
                "value": "low16(-(word(0x88806) + word(0x86e)))",
            },
            "mixed_states_9_10_direct_correction_writes": 0,
            "synthetic_arithmetic_cases": len(cmt1_correction_models),
            "value_width_bits": 16,
            "callee_side_effects_excluded": False,
        },
    }

    # The state selector indexes seven (command, callback) pairs.  One direct
    # CMT2 configuration loads the callback from the selected row; a separate
    # fixed route uses 0xd437.  Record aggregate addresses only, not code bytes.
    cmt2_commands = (3, 1, 2, 1, 2, 7, 8)
    cmt2_primary_targets = (0xD589, 0xD5B2, 0xD7FE, 0xD9B4,
                            0xDAAB, 0xDBC6, 0xDC65)
    cmt2_primary_table = []
    for selector, (command, target) in enumerate(zip(cmt2_commands,
                                                      cmt2_primary_targets)):
        actual = unpack_from("<II", image, 0x18EB8 + selector * 8)
        require(actual == (command, RX_BASE + target), "CMT2 callback table row")
        cmt2_primary_table.append({
            "selector": selector, "command_code": command,
            "callback_target_offset": hex(target),
        })
    cmt2_pointer_counts = {
        hex(target): image.count((RX_BASE + target).to_bytes(4, "little"))
        for target in cmt2_primary_targets
    }
    require(list(cmt2_pointer_counts.values()) == [3, 3, 3, 2, 2, 2, 2] and
            image[0xD427:0xD42D] == b"\xa8\x6a\xfb\x1a\xe8\x03" and
            immediate_register(0xD4B7) == (2, RX_BASE + 0xD437) and
            image[0xD4BD:0xD4C0] == b"\x75\x41\x64",
            "CMT2 callback sources")
    cmt2_callback_sources = {
        "primary_table_offset": "0x18eb8",
        "primary_table": cmt2_primary_table,
        "table_selected_configuration_call": "0xd42d",
        "table_selected_compare_value": 1000,
        "primary_target_pointer_occurrences": cmt2_pointer_counts,
        "additional_fixed_route": {
            "configuration_call": "0xd4c2", "callback_target_offset": "0xd437",
            "compare_value": 100,
        },
        "distinct_bounded_callback_targets": 8,
    }

    # Six primary callbacks read the same byte at address 0x0a and have an
    # explicit state-1 branch.  Keep the proof at aggregate/control-flow level:
    # bind the immediate loads, self-rearm targets, compare values and the
    # argument passed to the shared 0xd278 helper without publishing code bytes.
    cmt2_state_targets = cmt2_primary_targets[1:]
    cmt2_state_loads = (0xD5C3, 0xD80F, 0xD9C5, 0xDABC, 0xDBD7, 0xDC76)
    cmt2_state_compares = (0xD5D1, 0xD81D, 0xD9D3, 0xDACA, 0xDBE5, 0xDC84)
    require(all(immediate_register(pos) == (14, 0x0A)
                for pos in cmt2_state_loads) and
            all(image[pos:pos + 2] == b"\x61\x1e"
                for pos in cmt2_state_compares),
            "CMT2 common state-1 tests")

    cmt2_self_loads = (0xD5F7, 0xD841, 0xDA09, 0xDAF8, 0xDC1B, 0xDCBB)
    require([immediate_register(pos)[1] - RX_BASE for pos in cmt2_self_loads] ==
            list(cmt2_state_targets), "CMT2 state-1 self-rearm targets")

    def cmt2_u16_immediate(pos, register):
        require(image[pos:pos + 2] == bytes((0xfb, register << 4 | 0x0a)),
                "CMT2 16-bit immediate")
        return int.from_bytes(image[pos + 2:pos + 4], "little")

    cmt2_rearm_calls = (0xD601, 0xD612, 0xD84E, 0xDA15,
                        0xDB04, 0xDC27, 0xDCC7)
    require(all(relative_target(pos, 2) == cmt_configuration_entry
                for pos in cmt2_rearm_calls), "CMT2 state-1 rearm calls")
    cmt2_shared_calls = (0xD65C, 0xD853, 0xDA1A, 0xDB09, 0xDC2C, 0xDCCC)
    require(all(relative_target(pos, 2) == 0xD278 for pos in cmt2_shared_calls) and
            [image[pos - 1] >> 4 for pos in cmt2_shared_calls] == [3, 5, 3, 5, 3, 5],
            "CMT2 state-1 shared-helper arguments")
    require(cmt2_u16_immediate(0xD5D5, 12) == 1800 and
            cmt2_u16_immediate(0xD60C, 14) == 2000 and
            cmt2_u16_immediate(0xD81F, 8) == 600 and
            cmt2_u16_immediate(0xD84A, 1) == 4700 and
            all(image[pos:pos + 4] == b"\xfb\x1a\xe8\x03"
                for pos in (0xDA0F, 0xDAFE, 0xDC23, 0xDCC3)),
            "CMT2 state-1 compare values")

    cmt2_delta_sites = (0xD9FE, 0xDAF0, 0xDC0A, 0xDCAA)
    require(all(image[pos:pos + 5] == b"\xdc\x7e\x06\x48\x8e"
                for pos in cmt2_delta_sites) and
            all(image[pos:pos + 3] == b"\x06\x40\x9e"
                for pos in (0xDA03, 0xDAF5, 0xDC15, 0xDCB5)),
            "CMT2 state-1 delta formula")
    require(image[0xD838:0xD841] ==
            b"\xfb\xe2\xfa\x03\x00\x00\xf8\xe5\x00",
            "CMT2 state-1 zero delta")

    # The first table target does not read the common state byte.  It refreshes
    # the channel descriptor, tests a separate bit and selects argument 0 or 4
    # for the same shared helper before joining the local continuation.
    require(immediate_register(0xD589) == (1, RX_BASE + 0x210) and
            image[0xD58F:0xD592] == b"\x71\x11\x60" and
            relative_target(0xD592, 3) == 0x8633 and
            immediate_register(0xD596) == (14, 0x1344) and
            image[0xD59C:0xD5A1] == b"\xf5\xe2\x04\x21\x0c" and
            image[0xD5A1:0xD5A4] == b"\x75\x41\x80" and
            relative_target(0xD5A4, 3) == 0x1C6C and
            image[0xD5A8:0xD5AD] == b"\x66\x01\x0b\x66\x41" and
            relative_target(0xD5AD, 2) == 0xD278 and
            image[0xD5B0:0xD5B2] == b"\x2e\x96",
            "CMT2 non-state-byte callback branch")

    # The extra fixed callback either retries itself, or selects one of two
    # primary targets from the 0x3f4 word.  This is a pure branch model; it does
    # not attach a camera/mechanical meaning to either route.
    require(image[0xD43F:0xD444] == b"\xf5\x61\x02\x21\x75" and
            immediate_register(0xD464) == (14, 0x3F4) and
            immediate_register(0xD489) == (2, RX_BASE + 0xD589) and
            cmt2_u16_immediate(0xD48F, 1) == 6000 and
            immediate_register(0xD4A3) == (2, RX_BASE + 0xD7FE) and
            cmt2_u16_immediate(0xD4A9, 1) == 300 and
            immediate_register(0xD4B7) == (2, RX_BASE + 0xD437) and
            image[0xD4BD:0xD4C0] == b"\x75\x41\x64",
            "CMT2 fixed callback routing")

    def model_cmt2_fixed_route(already_active, word_0x3f4):
        if already_active:
            return 0xD437, 100
        if word_0x3f4:
            return 0xD7FE, 300
        return 0xD589, 6000

    cmt2_fixed_cases = [
        (active, word, *model_cmt2_fixed_route(active, word))
        for active in (False, True) for word in (0, 1)
    ]
    require(cmt2_fixed_cases == [
        (False, 0, 0xD589, 6000), (False, 1, 0xD7FE, 300),
        (True, 0, 0xD437, 100), (True, 1, 0xD437, 100),
    ], "CMT2 fixed callback route model")

    def model_cmt2_delta(word_0x3f6, word_0x3f8, word_0x3f4):
        return (word_0x3f6 + word_0x3f8 - word_0x3f4) & 0xffff

    cmt2_delta_inputs = ((0, 0, 0), (1, 2, 3), (0xffff, 1, 0),
                         (0, 0, 1), (0x8000, 0x8000, 1))
    cmt2_delta_results = [model_cmt2_delta(*case) for case in cmt2_delta_inputs]
    require(cmt2_delta_results == [0, 0, 0, 0xffff, 0xffff],
            "CMT2 state-1 delta model")

    # Four table callbacks form two signed-16 threshold pairs outside state 1.
    # One member of each pair takes its side helper only above the reference
    # and the other only below it; equality joins the same completion sequence.
    require(image[0xDA8D:0xDA94] == b"\xdc\xae\x06\x44\x8e\x2b\x08" and
            relative_target(0xDA94, 3) == 0x1B8A and
            relative_target(0xDA9A, 2) == 0xD546 and
            image[0xDA9D:0xDA9F] == b"\x66\x41" and
            relative_target(0xDA9F, 2) == 0xD278 and
            image[0xDAA2:0xDAA4] == b"\xd0\x79" and
            image[0xDBA8:0xDBAF] == b"\xdc\xae\x06\x44\x8e\x28\x08" and
            relative_target(0xDBAF, 3) == 0x1BEB and
            relative_target(0xDBB5, 2) == 0xD546 and
            image[0xDBB8:0xDBBA] == b"\x66\x41" and
            relative_target(0xDBBA, 2) == 0xD278 and
            image[0xDBBD:0xDBBF] == b"\xd0\x79" and
            image[0xDC3E:0xDC41] == b"\x75\x42\xc8" and
            relative_target(0xDC43, 3) == 0x8606 and
            image[0xDC47:0xDC4E] == b"\xdc\xae\x06\x44\x8e\x2b\x08" and
            relative_target(0xDC4E, 3) == 0x209F and
            relative_target(0xDC54, 2) == 0xD546 and
            image[0xDC57:0xDC59] == b"\x66\x41" and
            relative_target(0xDC59, 2) == 0xD278 and
            image[0xDC5C:0xDC5E] == b"\xd0\x79" and
            image[0xDCD5:0xDCD8] == b"\x75\x42\x96" and
            relative_target(0xDCDA, 3) == 0x8606 and
            image[0xDCDE:0xDCE5] == b"\xdc\xae\x06\x44\x8e\x28\x08" and
            relative_target(0xDCE5, 3) == 0x210D and
            relative_target(0xDCEB, 2) == 0xD546 and
            image[0xDCEE:0xDCF0] == b"\x66\x41" and
            relative_target(0xDCF0, 2) == 0xD278 and
            image[0xDCF3:0xDCF5] == b"\xd0\x79",
            "CMT2 non-state-1 signed threshold pairs")

    def signed_word(value):
        value &= 0xffff
        return value - 0x10000 if value & 0x8000 else value

    def model_cmt2_threshold(target, word_0x3fa, word_0x3f8):
        current, reference = map(signed_word, (word_0x3fa, word_0x3f8))
        if target in (0xD9B4, 0xDBC6):
            helper = {0xD9B4: "0x1b8a", 0xDBC6: "0x209f"}[target]
            return helper if current > reference else "completion"
        require(target in (0xDAAB, 0xDC65), "CMT2 threshold model target")
        helper = {0xDAAB: "0x1beb", 0xDC65: "0x210d"}[target]
        return helper if current < reference else "completion"

    cmt2_threshold_inputs = (
        (0x0000, 0x0000), (0x0001, 0x0000), (0x0000, 0x0001),
        (0xffff, 0x0000), (0x0000, 0xffff),
        (0x7fff, 0x8000), (0x8000, 0x7fff),
    )
    cmt2_threshold_results = {
        hex(target): [model_cmt2_threshold(target, *case)
                      for case in cmt2_threshold_inputs]
        for target in (0xD9B4, 0xDAAB, 0xDBC6, 0xDC65)
    }
    require(cmt2_threshold_results == {
        "0xd9b4": ["completion", "0x1b8a", "completion", "completion",
                   "0x1b8a", "0x1b8a", "completion"],
        "0xdaab": ["completion", "completion", "0x1beb", "0x1beb",
                   "completion", "completion", "0x1beb"],
        "0xdbc6": ["completion", "0x209f", "completion", "completion",
                   "0x209f", "0x209f", "completion"],
        "0xdc65": ["completion", "completion", "0x210d", "0x210d",
                   "completion", "completion", "0x210d"],
    }, "CMT2 signed threshold model")

    # The first signed-threshold pair computes the argument for 0x8606 from
    # bounded byte/word state.  Keep the two schedules separate: 0xd9b4 uses
    # byte(0x10), while 0xdaab first forms the signed 16-bit reference-current
    # delta.  In both paths word(0x3fc) is an unsigned floor and delta +1 is a
    # final 3000 override.  Bind every immediate and branch-shaped boundary so
    # the model cannot silently drift from the original RX path.
    require(immediate_register(0xDA2C) == (14, 16) and
            cmt2_u16_immediate(0xDA34, 2) == 2000 and
            cmt2_u16_immediate(0xDA3E, 2) == 1200 and
            cmt2_u16_immediate(0xDA44, 2) == 900 and
            image[0xDA48:0xDA4B] == b"\xf5\xb4\x02" and
            all(cmt2_u16_immediate(pos, 2) == value for pos, value in (
                (0xDA53, 800), (0xDA5B, 700), (0xDA63, 600), (0xDA69, 500))) and
            immediate_register(0xDA6D) == (14, 0x3FC) and
            image[0xDA73:0xDA79] == b"\x5c\xee\x47\xe2\x22\x04" and
            image[0xDA7B:0xDA83] == b"\xdc\xae\x06\x40\x8e\x61\x1e\x1d" and
            cmt2_u16_immediate(0xDA83, 2) == 3000 and
            relative_target(0xDA89, 3) == 0x8606,
            "CMT2 0xd9b4 dynamic 0x8606 argument")
    require(image[0xDB0F:0xDB14] == b"\xdc\x8b\x06\x40\xab" and
            immediate_register(0xDB22) == (15, 0x1160) and
            image[0xDB28:0xDB2B] == b"\xf5\xf4\x02" and
            cmt2_u16_immediate(0xDB2D, 15) == 3000 and
            cmt2_u16_immediate(0xDB31, 2) == 2000 and
            cmt2_u16_immediate(0xDB35, 5) == 900 and
            cmt2_u16_immediate(0xDB39, 4) == 1100 and
            immediate_register(0xDB53) == (3, 16) and
            all(cmt2_u16_immediate(pos, 5) == value for pos, value in (
                (0xDB61, 800), (0xDB69, 700), (0xDB71, 600), (0xDB77, 500))) and
            immediate_register(0xDB8F) == (5, 0x3FC) and
            image[0xDB95:0xDB9D] == b"\x5c\x55\x47\x52\x22\x04\xef\x52" and
            image[0xDB9D:0xDBA2] == b"\x61\x1e\x1b\xef\xf2" and
            relative_target(0xDBA4, 3) == 0x8606,
            "CMT2 0xdaab dynamic 0x8606 argument")

    def model_cmt2_d9b4_argument(mode_byte, flag_bit4, floor_word,
                                  current_minus_reference):
        if flag_bit4:
            bands = ((3, 2000), (5, 1200), (7, 900), (9, 800),
                     (11, 700), (13, 600), (255, 500))
        else:
            bands = ((3, 2000), (5, 1200), (255, 900))
        base = next(value for upper, value in bands if mode_byte <= upper)
        argument = max(base, floor_word & 0xffff)
        if signed_word(current_minus_reference) == 1:
            argument = 3000
        return argument

    def model_cmt2_daab_argument(mode_byte, flag_bit4, floor_word,
                                 reference_minus_current):
        delta = signed_word(reference_minus_current)
        if delta <= 5:
            base = 3000
        elif delta <= 8:
            base = 2000
        elif delta <= 10:
            base = 1100
        elif not flag_bit4:
            base = 900
        else:
            bands = ((1, 900), (3, 800), (5, 700), (7, 600), (255, 500))
            base = next(value for upper, value in bands if mode_byte <= upper)
        argument = max(base, floor_word & 0xffff)
        if delta == 1:
            argument = 3000
        return argument

    mode_boundaries = (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11,
                       12, 13, 14, 255)
    floor_boundaries = (0, 499, 500, 699, 700, 899, 900, 1099, 1100,
                        1199, 1200, 1999, 2000, 2999, 3000, 0xffff)
    d9b4_deltas = (0xffff, 0, 1, 2, 0x7fff, 0x8000)
    daab_deltas = (0x8000, 0xffff, 0, 1, 2, 5, 6, 8, 9, 10, 11, 0x7fff)
    d9b4_argument_cases = [
        model_cmt2_d9b4_argument(mode, flag, floor, delta)
        for mode in mode_boundaries for flag in (False, True)
        for floor in floor_boundaries for delta in d9b4_deltas
    ]
    daab_argument_cases = [
        model_cmt2_daab_argument(mode, flag, floor, delta)
        for mode in mode_boundaries for flag in (False, True)
        for floor in floor_boundaries for delta in daab_deltas
    ]
    require(set(d9b4_argument_cases) ==
            {500, 600, 699, 700, 800, 899, 900, 1099, 1100, 1199, 1200,
             1999, 2000, 2999, 3000, 0xffff} and
            set(daab_argument_cases) ==
            {500, 600, 699, 700, 800, 899, 900, 1099, 1100, 1199, 1200,
             1999, 2000, 2999, 3000, 0xffff},
            "CMT2 dynamic argument boundary models")

    # 0xd7fe has two additional explicit state gates outside the state-1
    # rearm.  State 2 is a short, closed cleanup path; all states other than
    # 1, 2 and 5 fall through to the callback exit.  State 5 remains the long
    # branch and is deliberately not summarized as a solved whole here.
    require(image[0xD859:0xD85B] == b"\x61\x5e" and
            immediate_register(0xD85B) == (9, 0x3F8) and
            image[0xD864:0xD867] == b"\x3b\x1f\x01" and
            image[0xD983:0xD987] == b"\x61\x2e\x21\x28" and
            relative_target(0xD987, 2) == 0xD546 and
            immediate_register(0xD98A) == (1, 0x1344) and
            image[0xD990:0xD998] == b"\xb1\x11\x64\x41\xfd\x74\xf1\x02" and
            relative_target(0xD998, 2) == 0xD278 and
            relative_target(0xD99D, 3) == 0x1C6C and
            immediate_register(0xD9A1) == (14, 0x3F4) and
            image[0xD9A7:0xD9AD] == b"\xf8\x95\x00\xf8\xe5\x00",
            "CMT2 0xd7fe state-2 cleanup path")

    def model_cmt2_d7fe_dispatch(state):
        if state == 1:
            return "state_1_rearm"
        if state == 5:
            return "state_5_long_path"
        if state == 2:
            return "state_2_cleanup"
        return "callback_exit"

    d7fe_dispatch_cases = [model_cmt2_d7fe_dispatch(state) for state in range(256)]
    require({route: d7fe_dispatch_cases.count(route) for route in set(d7fe_dispatch_cases)} == {
        "state_1_rearm": 1, "state_2_cleanup": 1, "state_5_long_path": 1,
        "callback_exit": 253,
    }, "CMT2 0xd7fe byte-state dispatch model")
    d7fe_state_2_cases = [2 if bit_2 else 0 for bit_2 in (False, True)]
    require(d7fe_state_2_cases == [0, 2], "CMT2 0xd7fe state-2 bit model")

    # Before the long state-5 branch calls 0x8606 it selects a bounded
    # argument from the signed reference word, two flags and byte(0x10).
    # Only the flag-bit4 path applies the unsigned word(0x3fc) floor before
    # the flag-bit1 schedule can replace it.
    require(immediate_register(0xD875) == (14, 16) and
            image[0xD87B:0xD87E] == b"\xf5\x74\x02" and
            all(cmt2_u16_immediate(pos, reg) == value
                for pos, reg, value in (
                    (0xD880, 15, 900), (0xD884, 5, 800), (0xD888, 4, 700),
                    (0xD88C, 3, 2000), (0xD890, 2, 1600), (0xD894, 1, 1100))) and
            image[0xD89A:0xD89E] == b"\x61\x1e\x2a\x05" and
            image[0xD8A1:0xD8A5] == b"\x61\x3e\x2b\x04" and
            image[0xD8A9:0xD8AD] == b"\x61\x3e\x2a\x06" and
            image[0xD8B1:0xD8B5] == b"\x61\x6e\x2b\x0a" and
            image[0xD8B5:0xD8B9] == b"\x61\x9e\xef\x52" and
            image[0xD8BD:0xD8C0] == b"\xf5\x71\x01" and
            cmt2_u16_immediate(0xD8C4, 2) == 3000 and
            cmt2_u16_immediate(0xD8D4, 2) == 1200 and
            immediate_register(0xD906) == (14, 0x3FC) and
            image[0xD90C:0xD914] == b"\x5c\xe2\x47\x23\x23\x04\xef\x32" and
            relative_target(0xD916, 3) == 0x8606,
            "CMT2 0xd7fe state-5 dynamic 0x8606 argument")

    def model_cmt2_d7fe_state_5_argument(mode_byte, flag_bit4, flag_bit1,
                                         floor_word, reference_word):
        reference = signed_word(reference_word)
        mode_low = 900 if mode_byte <= 1 else 800 if mode_byte <= 3 else 700
        flag_high = (900 if mode_byte <= 1 else 800 if mode_byte <= 3 else
                     700 if mode_byte <= 5 else 600)
        r3 = 2000
        if not flag_bit4:
            if reference <= 3:
                argument = 2000
            elif reference <= 6:
                argument = 1600
            elif reference < 9:
                argument = 1100
            else:
                argument = mode_low
            r15 = 900
        else:
            r15 = flag_high
            if reference <= 3:
                r3 = 2000
            elif reference <= 6:
                r3 = 1600
            elif reference <= 8:
                r3 = 1100
            elif reference < 11:
                r3 = 700
            else:
                r3 = r15
            argument = max(r3, floor_word & 0xffff)
        if flag_bit1:
            if reference <= 4:
                argument = 3000
            elif reference <= 6:
                argument = r3
            elif reference < 9:
                argument = 1200
            else:
                argument = r15
        return argument

    d7fe_reference_boundaries = (
        0x8000, 0xffff, 0, 1, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0x7fff)
    d7fe_state_5_argument_cases = [
        model_cmt2_d7fe_state_5_argument(mode, flag4, flag1, floor, reference)
        for mode in mode_boundaries for flag4 in (False, True)
        for flag1 in (False, True) for floor in floor_boundaries
        for reference in d7fe_reference_boundaries
    ]
    refs = (0xffff, 3, 4, 5, 6, 7, 8, 9, 10, 11)
    require([model_cmt2_d7fe_state_5_argument(0, False, False, 0, ref)
             for ref in refs] ==
            [2000, 2000, 1600, 1600, 1600, 1100, 1100, 900, 900, 900] and
            [model_cmt2_d7fe_state_5_argument(6, True, False, 0, ref)
             for ref in refs] ==
            [2000, 2000, 1600, 1600, 1600, 1100, 1100, 700, 700, 600] and
            [model_cmt2_d7fe_state_5_argument(6, True, True, 0, ref)
             for ref in refs] ==
            [3000, 3000, 3000, 1600, 1600, 1200, 1200, 600, 600, 600] and
            all(model_cmt2_d7fe_state_5_argument(6, True, False, 2500, ref) == 2500
                for ref in refs),
            "CMT2 0xd7fe state-5 argument boundary model")

    cmt2_callback_sources["state_transitions"] = {
        "state_byte_address": "0xa",
        "non_state_byte_primary_target": "0xd589",
        "non_state_byte_target_flow": {
            "tested_bit": "bit 2 of byte(0x1348)",
            "clear_argument_to_0xd278": 0,
            "set_argument_to_0xd278": 4,
            "clear_only_helper": {"target": "0x1c6c", "argument": 128},
            "continuation": "0xd546",
        },
        "state_aware_primary_targets": 6,
        "state_1_rearm_matrix": [
            {"target": "0xd5b2", "compare_values": [1800, 2000],
             "selection": "bit 1 of byte(0x1161)",
             "argument_to_0xd278": 3,
             "word_0x3fa": "word(0x3f6) + (bit 4 of byte(0x1162) clear ? 4 : 0)"},
            {"target": "0xd7fe", "compare_values": [600, 4700],
             "selection": "bit 1 of byte(0x1161)",
             "argument_to_0xd278": 5, "word_0x3fa": "0"},
            {"target": "0xd9b4", "compare_values": [1000],
             "argument_to_0xd278": 3, "word_0x3fa": "shared_delta"},
            {"target": "0xdaab", "compare_values": [1000],
             "argument_to_0xd278": 5, "word_0x3fa": "shared_delta"},
            {"target": "0xdbc6", "compare_values": [1000],
             "argument_to_0xd278": 3, "word_0x3fa": "shared_delta"},
            {"target": "0xdc65", "compare_values": [1000],
             "argument_to_0xd278": 5, "word_0x3fa": "shared_delta"},
        ],
        "shared_delta": {
            "formula": "low16(word(0x3f6) + word(0x3f8) - word(0x3f4))",
            "targets": ["0xd9b4", "0xdaab", "0xdbc6", "0xdc65"],
            "synthetic_cases": len(cmt2_delta_inputs),
        },
        "non_state_1_threshold_pairs": {
            "comparison": "signed16(word(0x3fa)) versus signed16(word(0x3f8))",
            "0xd9b4": {
                "side_helper": "0x1b8a", "side_condition": "current > reference",
            },
            "0xdaab": {
                "side_helper": "0x1beb", "side_condition": "current < reference",
            },
            "0xdbc6": {
                "pre_compare_helper_0x8606_argument": 200,
                "side_helper": "0x209f", "side_condition": "current > reference",
            },
            "0xdc65": {
                "pre_compare_helper_0x8606_argument": 150,
                "side_helper": "0x210d", "side_condition": "current < reference",
            },
            "equality_route": "completion",
            "completion_sequence": {
                "helper": "0xd546", "argument_to_0xd278": 4,
                "copy": "word(0x3f4) = word(0x3f6)",
            },
            "synthetic_cases": sum(len(rows) for rows in cmt2_threshold_results.values()),
        },
        "non_state_1_dynamic_arguments": {
            "common": {
                "helper": "0x8606", "floor": "unsigned max with word(0x3fc)",
                "delta_plus_1_override": 3000,
                "override_applied_after_floor": True,
            },
            "0xd9b4": {
                "mode": "byte(0x10)", "delta": "signed16(word(0x3fa)-word(0x3f8))",
                "flag_clear_bands": [[3, 2000], [5, 1200], [255, 900]],
                "flag_set_bands": [[3, 2000], [5, 1200], [7, 900], [9, 800],
                                   [11, 700], [13, 600], [255, 500]],
                "synthetic_cases": len(d9b4_argument_cases),
            },
            "0xdaab": {
                "mode": "byte(0x10)", "delta": "signed16(word(0x3f8)-word(0x3fa))",
                "delta_bands": [[5, 3000], [8, 2000], [10, 1100]],
                "above_10_flag_clear": 900,
                "above_10_flag_set_mode_bands":
                    [[1, 900], [3, 800], [5, 700], [7, 600], [255, 500]],
                "synthetic_cases": len(daab_argument_cases),
            },
            "flag": "bit 4 of byte(0x1162)",
            "synthetic_cases": len(d9b4_argument_cases) + len(daab_argument_cases),
        },
        "0xd7fe_state_dispatch": {
            "state_1": "state_1_rearm",
            "state_5": "state_5_long_path",
            "state_2": "state_2_cleanup",
            "other_byte_values": "callback_exit",
            "state_2_cleanup": {
                "tested_bit": "bit 2 of byte(0x1348)",
                "clear_argument_to_0xd278": 0,
                "set_argument_to_0xd278": 2,
                "helper": {"target": "0x1c6c", "argument": 128},
                "zeroed_words": ["0x3f8", "0x3f4"],
            },
            "state_dispatch_synthetic_cases": len(d7fe_dispatch_cases),
            "state_2_synthetic_cases": len(d7fe_state_2_cases),
            "state_5_full_path_resolved": False,
        },
        "0xd7fe_state_5_dynamic_argument": {
            "helper": "0x8606",
            "mode": "byte(0x10)",
            "reference": "signed16(word(0x3f8))",
            "flags": ["bit 4 of byte(0x1162)", "bit 1 of byte(0x1161)"],
            "flag_bit4_clear_mode_bands_above_8":
                [[1, 900], [3, 800], [255, 700]],
            "flag_bit4_set_mode_bands_above_10":
                [[1, 900], [3, 800], [5, 700], [255, 600]],
            "flag_bit4_set_floor": "unsigned max with word(0x3fc)",
            "flag_bit1_overrides_floor": True,
            "synthetic_cases": len(d7fe_state_5_argument_cases),
            "callee_side_effects_included": False,
        },
        "fixed_route": {
            "active_test": "bit 1 of byte(0x1162)",
            "active": {"target": "0xd437", "compare": 100},
            "inactive_word_0x3f4_zero": {"target": "0xd589", "compare": 6000},
            "inactive_word_0x3f4_nonzero": {"target": "0xd7fe", "compare": 300},
            "synthetic_cases": len(cmt2_fixed_cases),
        },
        "camera_or_mechanical_meaning_confirmed": False,
    }

    # CMT3 is configured with CKS=2, CMCOR=low16(input*250), CMCNT=0 and its
    # ICU enable bit cleared.  It starts the counter, polls IR031 while running
    # two service helpers, then stops the counter.  It does not call the
    # callback setter; indirect setter calls elsewhere remain outside this proof.
    cmt3_poll_entry = 0x9B1C
    cmt3_descriptor = actual_cmt_descriptors[3]
    require(immediate_register(0x9B1E) == (7, RX_BASE + 0x210) and
            image[0x9B24:0x9B2A] == b"\xef\x16\x72\x77\x90\x00" and
            relative_target(0x9B2E, 3) == 0x85DE and
            image[0x9B32:0x9B38] == b"\x76\x16\xfa\x00\x5f\x62" and
            relative_target(0x9B3A, 3) == 0x8606 and
            relative_target(0x9B44, 3) == 0x85FC and
            relative_target(0x9B4A, 3) == 0x8633 and
            relative_target(0x9B52, 3) == 0x8639 and
            relative_target(0x9B58, 3) == 0x8617 and
            relative_target(0x9B5E, 3) == 0x8629 and
            image[0x9B6E:0x9B76] == b"\xef\x71\x6f\x67\x04\x99\xea\xff",
            "CMT3 polling path")
    cmt3_calls = direct_relative_census(cmt3_poll_entry)
    require(cmt3_calls == [
        (0xCAD0, "BSR.A"), (0xCAFD, "BSR.A"), (0xCB7C, "BSR.A"),
        (0xCB8F, "BSR.A"), (0xCBA1, "BSR.A"), (0xCC55, "BSR.A"),
        (0xCC80, "BSR.A"), (0xCF2F, "BSR.A"), (0xCFC4, "BSR.A"),
    ], "CMT3 polling caller census")

    def model_cmt3_compare(argument):
        return (argument * 250) & 0xffff

    cmt3_model_inputs = (0, 1, 3, 10, 22, 262, 263)
    cmt3_model_results = [model_cmt3_compare(value) for value in cmt3_model_inputs]
    require(cmt3_model_results == [0, 250, 750, 2500, 5500, 65500, 214],
            "CMT3 compare scaling model")
    cmt3_synchronous_polling = {
        "entry_offset": hex(cmt3_poll_entry),
        "descriptor_offset": "0x2a0", "descriptor_channel": cmt3_descriptor[0],
        "clock_divisor": 128, "compare_formula": "low16(input * 250)",
        "counter_initial": 0, "request_polled": "IR031",
        "interrupt_enable_register": "IER03", "interrupt_enable_bit": 7,
        "interrupt_enable_cleared": True, "callback_setter_called": False,
        "service_helpers_while_waiting": ["0x9ae7", "0x9daf"],
        "direct_call_sites": [hex(pos) for pos, _ in cmt3_calls],
        "direct_call_count": len(cmt3_calls),
        "constant_input_call_sites": {
            "0xcad0": 3, "0xcafd": 3, "0xcb8f": 3,
            "0xcc55": 22, "0xcc80": 10,
        },
        "ram_input_call_sites": ["0xcb7c", "0xcba1", "0xcf2f", "0xcfc4"],
        "synthetic_scaling_cases": [
            {"input": value, "cmcor": result}
            for value, result in zip(cmt3_model_inputs, cmt3_model_results)
        ],
    }
    cmt_callback_registration = {
        "configuration_entry": hex(cmt_configuration_entry),
        "direct_configuration_calls_or_tailcalls": len(cmt_configuration_calls),
        "configuration_call_sites": [hex(pos) for pos, _ in cmt_configuration_calls],
        "setter_offset": hex(cmt_setter),
        "direct_setter_calls": len(cmt_setter_calls),
        "descriptor_offset": "0x270", "descriptor_channel": cmt_descriptor[0],
        "descriptor_registers": {
            "CMSTR1": hex(cmt_descriptor[1]), "CMCR": hex(cmt_descriptor[3]),
            "CMCNT": hex(cmt_descriptor[4]), "CMCOR": hex(cmt_descriptor[5]),
        },
        "cmt2_clock_divisor": 32, "interrupt_priority": 13,
        "cmt3_direct_callback_registration_found": False,
        "indirect_callback_registration_excluded": False,
    }
    cmt_flows = {
        "registers": {hex(address): name for address, name in cmt_registers.items()},
        "descriptor_table": cmt_descriptor_table,
        "cmt0_setup": {
            "setup_offset": "0x81e4", "source_clock_hz_constant": cmt_clock,
            "clock_divisor": cmt_divisor, "target_interrupt_hz": cmt_tick_hz,
            "cmcor": cmt_compare, "cmcnt_initial": 0,
            "request_register": "IR028", "request_address": "0x8701c",
            "enable_register": "IER03", "enable_bit": 4,
            "count_start_register": "CMSTR0", "count_start_bit": 0,
        },
        "cmt0_service": {
            "target_offset": "0x8287", "counter_base": hex(cmt_tick_base),
            "counter_bits": 64, "counter_increment": 1,
            "rom_delta_address": hex(cmt_rom_delta_address),
            "rom_delta": cmt_rom_delta,
            "independent_accumulator_base": hex(cmt_accumulator_base),
            "independent_accumulators": 2, "pending_flag": hex(cmt_flag),
            "synthetic_wrap_cases": len(cmt_model_results),
        },
        "callback_dispatch": cmt_callback_dispatch,
        "callback_registration": cmt_callback_registration,
        "cmt2_callback_sources": cmt2_callback_sources,
        "cmt3_synchronous_polling": cmt3_synchronous_polling,
        "cmt1_service": cmt1_service,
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
                "cmt_flows": cmt_flows,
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
                "cmt_registers": "https://www.renesas.com/en/document/man/rx113-group-user-s-manual-hardware#page=108",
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

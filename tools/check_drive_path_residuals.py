"""Classify path literals outside two direct-reference censuses.

The report contains counts and modeled service events only.  It deliberately
omits path text, filenames, directories and extracted firmware resources.
"""
import argparse
from collections import Counter
import json
from pathlib import Path
import re
from struct import pack, unpack_from
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from tools import check_drive_path_namespace as namespace


FORMAT_RE = re.compile(rb"%(?:[-+ #0]*\d*(?:\.\d+)?)?[A-Za-z]")


def require(ok, label):
    if not ok:
        raise ValueError("drive path residuals: " + label)


def all_mov_pairs(rtos):
    """Return bounded A32 MOVW/MOVT values, including interior addresses."""
    last_low = {}
    pairs = []
    for offset in range(0, len(rtos) - 3, 4):
        word = unpack_from("<I", rtos, offset)[0]
        opcode = word & 0x0FF00000
        if opcode not in (0x03000000, 0x03400000):
            continue
        address = namespace.RTOS_BASE + offset
        register = (word >> 12) & 0xF
        immediate = ((word >> 4) & 0xF000) | (word & 0xFFF)
        if opcode == 0x03000000:
            last_low[register] = (address, immediate)
        elif register in last_low and address - last_low[register][0] <= 48:
            low_address, low = last_low[register]
            pairs.append((low_address, address, (immediate << 16) | low))
    return pairs


def thumb_mov_pairs(rtos):
    """Return bounded Thumb-2 MOVW/MOVT values at halfword boundaries."""
    candidates = []
    for offset in range(0, len(rtos) - 3, 2):
        first, second = unpack_from("<HH", rtos, offset)
        if first & 0xFBF0 == 0xF240:
            kind = "movw"
        elif first & 0xFBF0 == 0xF2C0:
            kind = "movt"
        else:
            continue
        if second & 0x8000:
            continue
        register = (second >> 8) & 0xF
        immediate = ((first & 0xF) << 12) | (((first >> 10) & 1) << 11)
        immediate |= ((second >> 12) & 7) << 8 | (second & 0xFF)
        candidates.append((offset, kind, register, immediate))

    pairs = []
    for index, (offset, kind, register, low) in enumerate(candidates):
        if kind != "movw":
            continue
        for high_offset, high_kind, high_register, high in candidates[index + 1:]:
            if high_offset - offset > 16:
                break
            if high_register != register:
                continue
            if high_kind == "movt":
                pairs.append((namespace.RTOS_BASE + offset,
                              namespace.RTOS_BASE + high_offset,
                              (high << 16) | low))
            break
    return pairs


def _next_call_target(rtos, address):
    """Return the first direct call target after an address."""
    from capstone import CS_ARCH_ARM, CS_GRP_CALL, CS_MODE_ARM, Cs
    from capstone.arm import ARM_OP_IMM

    offset = address + 4 - namespace.RTOS_BASE
    machine = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    machine.detail = True
    for instruction in machine.disasm(rtos[offset:offset + 48], address + 4):
        if instruction.group(CS_GRP_CALL):
            require(instruction.operands and instruction.operands[0].type == ARM_OP_IMM,
                    "direct interior-token call")
            return instruction.operands[0].imm & ~1
    raise ValueError("drive path residuals: missing interior-token call")


def _pc_relative_reference_counts(rtos, targets):
    """Count aligned A32 ADD/SUB addresses formed directly from the PC."""
    counts = Counter()
    for offset in range(0, len(rtos) - 3, 4):
        word = unpack_from("<I", rtos, offset)[0]
        if word >> 28 == 0xF or (word >> 25) & 7 != 1:
            continue
        opcode = (word >> 21) & 0xF
        if opcode not in (2, 4) or (word >> 16) & 0xF != 15:
            continue
        rotate = ((word >> 8) & 0xF) * 2
        immediate = word & 0xFF
        if rotate:
            immediate = ((immediate >> rotate) | (immediate << (32 - rotate))) & 0xFFFFFFFF
        address = namespace.RTOS_BASE + offset
        value = (address + 8 + (immediate if opcode == 4 else -immediate)) & 0xFFFFFFFF
        if value in targets:
            counts[value] += 1
    return counts


def _thumb_pc_relative_reference_counts(rtos, targets):
    """Count Thumb ADR forms in the only range from which each target is reachable."""
    from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs

    counts = Counter()
    machine = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    seen = set()
    for target in targets:
        first = max(namespace.RTOS_BASE, target - 0x2000)
        last = min(namespace.RTOS_BASE + len(rtos) - 4, target + 0x2000)
        for address in range(first & ~1, last + 1, 2):
            if address in seen:
                continue
            seen.add(address)
            offset = address - namespace.RTOS_BASE
            instruction = next(machine.disasm(rtos[offset:offset + 4], address, 1), None)
            if instruction is None or not instruction.mnemonic.startswith("adr"):
                continue
            # Capstone prints the resolved address as the final immediate operand.
            try:
                value = int(instruction.op_str.rsplit("#", 1)[1], 0) & 0xFFFFFFFF
            except (IndexError, ValueError):
                continue
            if value in targets:
                counts[value] += 1
    return counts


def _relative_reference_counts(rtos, targets):
    """Count common aligned self-relative word and halfword table forms."""
    word_counts = Counter()
    halfword_rows = []
    for offset in range(0, len(rtos) - 3, 4):
        address = namespace.RTOS_BASE + offset
        value = unpack_from("<I", rtos, offset)[0]
        for bias in (0, 4, 8):
            target = (address + bias + value) & 0xFFFFFFFF
            if target in targets:
                word_counts[target] += 1
    for offset in range(0, len(rtos) - 1, 2):
        address = namespace.RTOS_BASE + offset
        value = unpack_from("<h", rtos, offset)[0]
        for bias in (0, 2, 4):
            target = (address + bias + value) & 0xFFFFFFFF
            if target in targets:
                halfword_rows.append((address, bias, value, target))
    return word_counts, halfword_rows


def _probe_nearby_thumb_literal(rtos, path_ranges, thumb_pairs):
    """Use a non-path neighbor as a decoder and original append-code control."""
    from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_THUMB, Uc
    from unicorn.arm_const import (UC_ARM_REG_PC, UC_ARM_REG_SL, UC_ARM_REG_SP,
                                   UC_CPU_ARM_CORTEX_A15)

    literal_address = 0x53CC6408
    literal_offset = literal_address - namespace.RTOS_BASE
    end = rtos.index(0, literal_offset)
    literal = bytes(rtos[literal_offset:end])
    require(len(literal) == 2, "Thumb positive-control literal boundary")
    require(not any(start <= literal_address < stop for start, stop in path_ranges),
            "Thumb positive control outside path literals")
    references = [row for row in thumb_pairs if row[2] == literal_address]
    require(len(references) == 1, "Thumb positive-control reference")

    cases = ((b"BASE", b"NAME"), (b"X", b""))
    for base, component in cases:
        machine = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        machine.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_A15)
        machine.mem_map(namespace.RTOS_BASE, (len(rtos) + 0xFFF) & ~0xFFF)
        machine.mem_map(0x10000000, 0x20000)
        machine.mem_write(namespace.RTOS_BASE, rtos)
        stack, source = 0x10008000, 0x10010000
        marker = b"Q"
        machine.mem_write(stack + 0x2C, base + b"\0" + b"Z" * 96)
        machine.mem_write(source, b"0" * 10 + marker + component + b"\0")
        machine.reg_write(UC_ARM_REG_SP, stack)
        machine.reg_write(UC_ARM_REG_SL, source)

        def stop_after_append(uc, address, size, data):
            if address == 0x526655B4:
                uc.emu_stop()

        machine.hook_add(UC_HOOK_CODE, stop_after_append)
        machine.emu_start(0x52665565, 0x526655B4, count=10000)
        require(machine.reg_read(UC_ARM_REG_PC) == 0x526655B4,
                "Thumb positive-control append return")
        result = bytes(machine.mem_read(stack + 0x2C, 80)).split(b"\0", 1)[0]
        require(result == base + marker + b" " + component + literal,
                "Thumb positive-control append order")
    return {
        "literal_is_separate_from_path_ranges": True,
        "literal_bytes": len(literal),
        "thumb_movw_movt_references": len(references),
        "executed_original_append_cases": len(cases),
        "append_order_verified_without_exporting_text": True,
    }


def _probe_i_string_pool_context(rtos, path_rows, thumb_pairs, residual):
    """Compare the I-template neighborhood with the full ASCII string pool."""
    from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_ARM, Uc
    from unicorn.arm_const import (UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0,
                                   UC_ARM_REG_R1, UC_ARM_REG_SP,
                                   UC_CPU_ARM_CORTEX_A15)

    string_re = re.compile(rb"[\x20-\x7e\t\r\n]{4,}\x00")
    all_rows = [(namespace.RTOS_BASE + match.start(), match.group()[:-1])
                for match in string_re.finditer(rtos)]
    all_strings = dict(all_rows)
    aligned = namespace._aligned_pointer_references(rtos, all_strings)
    a32_pairs = namespace._mov_pairs(rtos, all_strings)
    a32_values = {value for _, _, value in a32_pairs}
    thumb_values = {value for _, _, value in thumb_pairs if value in all_strings}
    direct_values = set(aligned) | a32_values | thumb_values

    window_start, window_stop = 0x53CC6000, 0x53CC7000
    window_rows = [(address, value) for address, value in all_rows
                   if window_start <= address < window_stop]
    window_addresses = {address for address, _ in window_rows}
    window_a32 = [(low, high, value) for low, high, value in a32_pairs
                  if value in window_addresses]
    window_thumb = [row for row in thumb_pairs if row[2] in window_addresses]
    i_in_window = [(address, value) for address, value in path_rows
                   if window_start <= address < window_stop and value.startswith(b"I:")]
    require(len(window_rows) == 100, "I string-pool window count")
    require(len(i_in_window) == 4, "I templates in string-pool window")
    require(len(window_a32) == 2 and not window_thumb,
            "I string-pool positive direct references")
    referenced_window_values = ({value for _, _, value in window_a32}
                                | ({value for value in aligned if value in window_addresses})
                                | {value for _, _, value in window_thumb})
    require(len(referenced_window_values) == 2, "I string-pool referenced values")
    require(not ({address for address, _ in i_in_window} & referenced_window_values),
            "I templates excluded from window direct references")

    c_templates = [address for address, value in path_rows
                   if address in residual and value.startswith(b"C:")
                   and FORMAT_RE.findall(value)]
    c_pages = {address & ~0xFFF for address in c_templates}
    c_window_rows = [(address, value) for address, value in all_rows
                     if any(page <= address < page + 0x1000 for page in c_pages)]
    c_window_addresses = {address for address, _ in c_window_rows}
    c_direct_values = direct_values & c_window_addresses
    require(len(c_templates) == 16 and len(c_pages) == 8,
            "C residual-template comparison windows")
    require(len(c_window_rows) == 931 and len(c_direct_values) == 730,
            "C residual-template comparison density")

    delivered = []
    payload = 0x12345678

    def execute(initial_result, wait_result):
        machine = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        machine.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_A15)
        machine.mem_map(namespace.RTOS_BASE, (len(rtos) + 0xFFF) & ~0xFFF)
        machine.mem_map(0x54500000, 0x200000)
        machine.mem_map(0x10000000, 0x10000)
        machine.mem_write(namespace.RTOS_BASE, rtos)
        machine.mem_write(0x545650D0, pack("<I", payload))
        machine.reg_write(UC_ARM_REG_SP, 0x1000F000)
        machine.reg_write(UC_ARM_REG_LR, 0x1000FF00)
        event = []

        def return_value(uc, value=0):
            uc.reg_write(UC_ARM_REG_R0, value)
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))

        def hook(uc, address, size, data):
            if address == 0x532FB9C8:
                return_value(uc)
            elif address == 0x5331BA7C:
                return_value(uc, initial_result)
            elif address == 0x5331BA80:
                return_value(uc, wait_result)
            elif address == 0x5331B2D8:
                event.append((uc.reg_read(UC_ARM_REG_R0), uc.reg_read(UC_ARM_REG_R1)))
                uc.emu_stop()
            elif address == 0x5331A748 and wait_result == 0:
                uc.emu_stop()

        machine.hook_add(UC_HOOK_CODE, hook)
        machine.emu_start(0x5331A708, 0, count=10000)
        require(machine.reg_read(UC_ARM_REG_PC) in (0x5331B2D8, 0x5331A748),
                "I string-pool branch stop")
        return event

    for initial_result, wait_result in ((1, 0), (0, 1), (0, 0)):
        delivered.append(execute(initial_result, wait_result))
    require(len(delivered[0]) == len(delivered[1]) == 1 and not delivered[2],
            "I string-pool branch delivery cases")
    selected = {delivered[0][0][0], delivered[1][0][0]}
    require(selected == referenced_window_values,
            "I string-pool branch selects both referenced literals")
    require(all(row[0][1] == payload for row in delivered[:2]),
            "I string-pool branch payload forwarding")

    return {
        "window_bytes": window_stop - window_start,
        "window_ascii_strings": len(window_rows),
        "window_strings_with_line_break": sum(b"\n" in value for _, value in window_rows),
        "window_strings_with_format_marker": sum(b"%" in value for _, value in window_rows),
        "window_I_path_templates": len(i_in_window),
        "window_unique_directly_referenced_strings": len(referenced_window_values),
        "window_aligned_pointer_references": sum(
            len(locations) for value, locations in aligned.items() if value in window_addresses),
        "window_a32_movw_movt_references": len(window_a32),
        "window_thumb2_movw_movt_references": len(window_thumb),
        "whole_rtos_ascii_strings": len(all_rows),
        "whole_rtos_unique_directly_referenced_strings": len(direct_values),
        "C_comparison_template_count": len(c_templates),
        "C_comparison_windows": len(c_pages),
        "C_comparison_window_ascii_strings": len(c_window_rows),
        "C_comparison_window_unique_directly_referenced_strings": len(c_direct_values),
        "executed_positive_control_cases": len(delivered),
        "distinct_referenced_literals_selected": len(selected),
        "no_delivery_control_cases": sum(not event for event in delivered),
        "both_deliveries_reach_same_modeled_sink": True,
        "modeled_payload_forwarded_unchanged": True,
        "scope": (
            "ASCII structure, aligned pointer and A32/Thumb-2 immediate references, plus one "
            "original branch with three modeled helper-return cases. Low direct-reference density "
            "does not prove that the I templates are dead or diagnostic-only. Text is omitted."
        ),
    }


def _probe_tail_token_compare(rtos, token_address, token_bytes):
    """Execute the original Thumb string comparison on four synthetic variants."""
    from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_THUMB, Uc
    from unicorn.arm_const import (UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0,
                                   UC_ARM_REG_R1, UC_ARM_REG_SP,
                                   UC_CPU_ARM_CORTEX_A15)

    token_offset = token_address - namespace.RTOS_BASE
    token = bytes(rtos[token_offset:token_offset + token_bytes])
    require(len(token) == token_bytes and rtos[token_offset + token_bytes] == 0,
            "tail token boundary")
    require(token and 65 <= token[0] <= 90, "case-change token input")
    cases = {
        "exact_copy_zero": token + b"\0",
        "case_changed_nonzero": bytes([token[0] + 32]) + token[1:] + b"\0",
        "longer_positive": token + b"X\0",
        "shorter_negative": token[:-1] + b"\0",
    }
    results = {}
    for label, candidate in cases.items():
        machine = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        machine.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_A15)
        machine.mem_map(namespace.RTOS_BASE, (len(rtos) + 0xFFF) & ~0xFFF)
        machine.mem_map(0x10000000, 0x10000)
        machine.mem_write(namespace.RTOS_BASE, rtos)
        machine.mem_write(0x10000000, candidate)
        machine.reg_write(UC_ARM_REG_R0, 0x10000000)
        machine.reg_write(UC_ARM_REG_R1, token_address)
        machine.reg_write(UC_ARM_REG_SP, 0x1000F000)
        machine.reg_write(UC_ARM_REG_LR, 0x1000FF01)

        def stop_at_return(uc, address, size, data):
            if address == 0x1000FF00:
                uc.emu_stop()

        machine.hook_add(UC_HOOK_CODE, stop_at_return)
        machine.emu_start(0x526AC5E9, 0x1000FF00, count=1000)
        require(machine.reg_read(UC_ARM_REG_PC) == 0x1000FF00,
                "tail token comparison return")
        value = machine.reg_read(UC_ARM_REG_R0)
        results[label] = value - (1 << 32) if value & 0x80000000 else value

    require(results["exact_copy_zero"] == 0, "exact tail token comparison")
    require(results["case_changed_nonzero"] != 0, "case-sensitive tail token comparison")
    require(results["longer_positive"] > 0 and results["shorter_negative"] < 0,
            "tail token length comparisons")
    return {
        "executed_cases": len(results),
        "exact_copy_zero": True,
        "case_changed_nonzero": True,
        "longer_positive": True,
        "shorter_negative": True,
        "scope": "Original Thumb comparison routine; token bytes are deliberately not reported.",
    }


def probe_extra_drive_transfer(rtos, path_address):
    """Run one original basic block with modeled file services."""
    from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_ARM, Uc
    from unicorn.arm_const import (UC_ARM_REG_CPSR, UC_ARM_REG_LR, UC_ARM_REG_PC,
                                   UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2,
                                   UC_ARM_REG_R3, UC_ARM_REG_R8, UC_ARM_REG_R10,
                                   UC_ARM_REG_R11, UC_ARM_REG_SP,
                                   UC_CPU_ARM_CORTEX_A15)

    frame, file_object, vtable = 0x10020000, 0x10020100, 0x10020200
    source, stack, stop = 0x10021000, 0x1004E000, 0x1004F000
    open_service, close_service, transfer_service = 0x10022000, 0x10022004, 0x10022008
    start, end = 0x52551E80, 0x52551EE8
    transfer_bytes = 37

    uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    uc.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_A15)
    uc.mem_map(namespace.RTOS_BASE, (len(rtos) + 0xFFF) & ~0xFFF)
    uc.mem_map(0x10000000, 0x60000)
    uc.mem_write(namespace.RTOS_BASE, rtos)
    uc.mem_write(file_object, pack("<I", vtable))
    uc.mem_write(vtable + 0x20, pack("<I", open_service))
    uc.mem_write(vtable + 0x24, pack("<I", close_service))
    uc.mem_write(vtable + 0x2C, pack("<I", transfer_service))
    uc.mem_write(frame - 0x98, pack("<I", source))
    uc.mem_write(frame - 0x88, pack("<I", transfer_bytes))
    uc.mem_write(source, bytes(range(transfer_bytes)))
    events = []

    def return_from_service(machine, value=1):
        machine.reg_write(UC_ARM_REG_R0, value)
        machine.reg_write(UC_ARM_REG_PC, machine.reg_read(UC_ARM_REG_LR))

    def hook(machine, address, size, data):
        if address == end or address == stop:
            machine.emu_stop()
        elif address == open_service:
            events.append(("open", machine.reg_read(UC_ARM_REG_R1),
                           machine.reg_read(UC_ARM_REG_R2)))
            machine.mem_write(machine.reg_read(UC_ARM_REG_R3), pack("<I", 0x5678))
            return_from_service(machine)
        elif address == transfer_service:
            events.append(("transfer", machine.reg_read(UC_ARM_REG_R1),
                           machine.reg_read(UC_ARM_REG_R2), machine.reg_read(UC_ARM_REG_R3)))
            return_from_service(machine)
        elif address == close_service:
            events.append(("close", machine.reg_read(UC_ARM_REG_R1),
                           machine.reg_read(UC_ARM_REG_R2)))
            return_from_service(machine)
        elif address == 0x530F26A4:
            return_from_service(machine, 0)

    uc.hook_add(UC_HOOK_CODE, hook)
    uc.reg_write(UC_ARM_REG_CPSR, 0x10)
    uc.reg_write(UC_ARM_REG_SP, stack)
    uc.reg_write(UC_ARM_REG_LR, stop)
    uc.reg_write(UC_ARM_REG_R8, file_object)
    uc.reg_write(UC_ARM_REG_R10, 0)
    uc.reg_write(UC_ARM_REG_R11, frame)
    uc.emu_start(start, end, count=200)

    require(uc.reg_read(UC_ARM_REG_PC) == end, "basic-block return")
    require([event[0] for event in events] == ["open", "transfer", "close"],
            "service sequence")
    require(events[0][1:] == (path_address, 0), "open arguments")
    require(events[1][1:] == (0x5678, source, transfer_bytes), "transfer arguments")
    require(events[2][1:] == (0x5678, 0), "close arguments")
    return {
        "executed_basic_blocks": 1,
        "service_sequence": ["open", "transfer_vslot_0x2c", "close"],
        "open_uses_extra_drive_literal": True,
        "open_mode": 0,
        "transfer_uses_modeled_handle_source_and_count": True,
        "close_uses_modeled_handle": True,
        "scope": (
            "Original basic-block instructions with modeled services. Direct entry does not prove "
            "surrounding-handler reachability, mounting, file existence or camera behavior."
        ),
    }


def probe_extra_drive_normal_gate(rtos, path_address):
    """Execute the normal conditional branch that surrounds the transfer block."""
    from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_ARM, Uc
    from unicorn.arm_const import (UC_ARM_REG_CPSR, UC_ARM_REG_LR, UC_ARM_REG_PC,
                                   UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2,
                                   UC_ARM_REG_R3, UC_ARM_REG_R8, UC_ARM_REG_R10,
                                   UC_ARM_REG_R11, UC_ARM_REG_SP,
                                   UC_CPU_ARM_CORTEX_A15)

    frame, holder, file_object, vtable = 0x10020000, 0x10020100, 0x10020200, 0x10020300
    source, input_object, stack, stop = 0x10021000, 0x10023000, 0x1004E000, 0x52551AB0
    services = {
        "open": 0x10022000,
        "close": 0x10022004,
        "read": 0x10022008,
        "transfer": 0x1002200C,
        "size": 0x10022010,
    }
    byte_count = 37
    case_rows = []

    for gate_result in (0, 1):
        machine = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        machine.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_A15)
        machine.mem_map(namespace.RTOS_BASE, (len(rtos) + 0xFFF) & ~0xFFF)
        machine.mem_map(0x10000000, 0x60000)
        machine.mem_write(namespace.RTOS_BASE, rtos)
        machine.mem_write(holder + 0x14, pack("<I", file_object))
        machine.mem_write(file_object, pack("<I", vtable))
        machine.mem_write(vtable + 0x20, pack("<I", services["open"]))
        machine.mem_write(vtable + 0x24, pack("<I", services["close"]))
        machine.mem_write(vtable + 0x28, pack("<I", services["read"]))
        machine.mem_write(vtable + 0x2C, pack("<I", services["transfer"]))
        machine.mem_write(vtable + 0x34, pack("<I", services["size"]))
        events = []

        def return_from_service(uc, value=0):
            uc.reg_write(UC_ARM_REG_R0, value)
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))

        def hook(uc, address, size, data):
            if address == stop:
                uc.emu_stop()
            elif address == 0x52F394EC:
                return_from_service(uc, input_object)
            elif address == 0x52F450E0:
                events.append(("gate", gate_result))
                return_from_service(uc, gate_result)
            elif address in (0x530FCED4, 0x52F4FD28, 0x52F4FD40, 0x530FFA40):
                return_from_service(uc)
            elif address == 0x52F3F764:
                return_from_service(uc, holder)
            elif address == 0x52F45218:
                return_from_service(uc, 0x10024000)
            elif address == 0x52F4F224:
                uc.mem_write(frame - 0x88, pack("<I", 1))
                uc.mem_write(frame - 0x80, pack("<I", byte_count))
                return_from_service(uc)
            elif address == 0x52F39624:
                events.append(("release_input", uc.reg_read(UC_ARM_REG_R0)))
                return_from_service(uc)
            elif address == 0x530F2668:
                return_from_service(uc, source)
            elif address == 0x530F26A4:
                events.append(("release_source", uc.reg_read(UC_ARM_REG_R0)))
                return_from_service(uc)
            elif address == services["open"]:
                path = uc.reg_read(UC_ARM_REG_R1)
                handle = 0x3333 if path == path_address else 0x2222
                events.append(("extra_open" if path == path_address else "source_open",
                               uc.reg_read(UC_ARM_REG_R2)))
                uc.mem_write(uc.reg_read(UC_ARM_REG_R3), pack("<I", handle))
                return_from_service(uc, 1)
            elif address == services["size"]:
                events.append(("source_size", uc.reg_read(UC_ARM_REG_R1)))
                uc.mem_write(uc.reg_read(UC_ARM_REG_R2), pack("<I", byte_count))
                return_from_service(uc, 1)
            elif address == services["read"]:
                count = uc.reg_read(UC_ARM_REG_R3)
                events.append(("source_read", uc.reg_read(UC_ARM_REG_R1), count))
                uc.mem_write(uc.reg_read(UC_ARM_REG_R2), b"R" * count)
                return_from_service(uc, 1)
            elif address == services["transfer"]:
                events.append(("extra_transfer", uc.reg_read(UC_ARM_REG_R1),
                               uc.reg_read(UC_ARM_REG_R3)))
                return_from_service(uc, 1)
            elif address == services["close"]:
                handle = uc.reg_read(UC_ARM_REG_R1)
                events.append(("extra_close" if handle == 0x3333 else "source_close", handle))
                return_from_service(uc, 1)

        machine.hook_add(UC_HOOK_CODE, hook)
        machine.reg_write(UC_ARM_REG_CPSR, 0x10)
        machine.reg_write(UC_ARM_REG_SP, stack)
        machine.reg_write(UC_ARM_REG_LR, 0x1004F000)
        machine.reg_write(UC_ARM_REG_R8, 0)
        machine.reg_write(UC_ARM_REG_R10, 0)
        machine.reg_write(UC_ARM_REG_R11, frame)
        machine.emu_start(0x52551A30, stop, count=2000)
        require(machine.reg_read(UC_ARM_REG_PC) == stop, "normal gate continuation")
        case_rows.append((gate_result, events))

    zero_events = [event[0] for event in case_rows[0][1]]
    nonzero_events = [event[0] for event in case_rows[1][1]]
    file_sequence = [name for name in nonzero_events
                     if name not in ("gate", "release_source", "release_input")]
    require(zero_events == ["gate", "release_input"], "zero gate skips file services")
    require(file_sequence == ["source_open", "source_size", "source_read", "source_close",
                              "extra_open", "extra_transfer", "extra_close"],
            "nonzero gate file-service sequence")
    transfer = next(event for event in case_rows[1][1] if event[0] == "extra_transfer")
    require(transfer[1:] == (0x3333, byte_count), "normal gate transfer arguments")
    return {
        "executed_gate_cases": 2,
        "zero_gate_file_service_calls": 0,
        "nonzero_gate_service_sequence": file_sequence,
        "nonzero_gate_transfer_uses_modeled_handle_and_count": True,
        "normal_continuation_rejoined_cases": 2,
        "scope": (
            "Original conditional branch and file-service blocks with modeled helpers. A nonzero "
            "modeled helper return selects the branch; its real producer condition, mounting, file "
            "existence and camera behavior remain unverified."
        ),
    }


def probe_extra_drive_gate_helper(rtos):
    """Execute the helper that supplies the normal transfer-branch condition."""
    from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_ARM, Uc
    from unicorn.arm_const import (UC_ARM_REG_CPSR, UC_ARM_REG_LR, UC_ARM_REG_PC,
                                   UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2,
                                   UC_ARM_REG_SP, UC_CPU_ARM_CORTEX_A15)

    holder, file_object, vtable = 0x10010000, 0x10010100, 0x10010200
    probe_service, result_service = 0x10012000, 0x10012004
    stack, stop = 0x1004E000, 0x1004F000
    cases = [(0, 1, 7), (1, 0, 7), (1, 1, 0), (1, 1, 7)]
    rows = []

    for predicate, probe_result, final_result in cases:
        machine = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        machine.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_A15)
        machine.mem_map(namespace.RTOS_BASE, (len(rtos) + 0xFFF) & ~0xFFF)
        machine.mem_map(0x10000000, 0x60000)
        machine.mem_write(namespace.RTOS_BASE, rtos)
        machine.mem_write(holder + 0x14, pack("<I", file_object))
        machine.mem_write(file_object, pack("<I", vtable))
        machine.mem_write(vtable + 0x84, pack("<I", probe_service))
        machine.mem_write(vtable + 0x14, pack("<I", result_service))
        events = []

        def return_from_service(uc, value):
            uc.reg_write(UC_ARM_REG_R0, value)
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))

        def hook(uc, address, size, data):
            if address == stop:
                uc.emu_stop()
            elif address == 0x5327F6B0:
                return_from_service(uc, 0x10020000)
            elif address == 0x5327F710:
                require(uc.reg_read(UC_ARM_REG_R1) == 5, "gate helper selector")
                return_from_service(uc, 0x10020100)
            elif address == 0x53298400:
                events.append("upstream_predicate")
                return_from_service(uc, predicate)
            elif address == 0x52F3F764:
                return_from_service(uc, holder)
            elif address == probe_service:
                events.append("service_probe")
                require(uc.reg_read(UC_ARM_REG_R2) == 0, "gate probe argument")
                return_from_service(uc, probe_result)
            elif address == result_service:
                events.append("service_result")
                require(uc.reg_read(UC_ARM_REG_R2) == 0, "gate result argument")
                return_from_service(uc, final_result)

        machine.hook_add(UC_HOOK_CODE, hook)
        machine.reg_write(UC_ARM_REG_CPSR, 0x10)
        machine.reg_write(UC_ARM_REG_SP, stack)
        machine.reg_write(UC_ARM_REG_LR, stop)
        machine.reg_write(UC_ARM_REG_R0, 0x10030000)
        machine.reg_write(UC_ARM_REG_R1, 0x10030100)
        machine.reg_write(UC_ARM_REG_R2, 0)
        machine.emu_start(0x52F450E0, stop, count=200)
        require(machine.reg_read(UC_ARM_REG_PC) == stop, "gate helper return")
        rows.append({
            "predicate": predicate,
            "probe": probe_result,
            "final_input": final_result,
            "return": machine.reg_read(UC_ARM_REG_R0),
            "events": events,
        })

    require([row["return"] for row in rows] == [0, 0, 0, 7], "gate helper returns")
    require([row["events"] for row in rows] == [
        ["upstream_predicate"],
        ["upstream_predicate", "service_probe"],
        ["upstream_predicate", "service_probe", "service_result"],
        ["upstream_predicate", "service_probe", "service_result"],
    ], "gate helper short circuit")
    return {
        "executed_cases": len(rows),
        "return_values": [row["return"] for row in rows],
        "short_circuit_event_counts": [len(row["events"]) for row in rows],
        "nonzero_requires_upstream_predicate_probe_and_final_result": True,
        "scope": (
            "Original helper with modeled upstream selector and two virtual services. The fixed "
            "service key and its real state are not reported or interpreted."
        ),
    }


def probe_extra_drive_claim_argument_flow(rtos):
    """Execute the caller slice that scales the optional numeric argument."""
    from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_ARM, Uc
    from unicorn.arm_const import (UC_ARM_REG_FP, UC_ARM_REG_LR, UC_ARM_REG_PC,
                                   UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2,
                                   UC_ARM_REG_SP, UC_CPU_ARM_CORTEX_A15)

    stack, frame, cell, text, input_object = (
        0x1004E000, 0x1004D000, 0x10020000, 0x10020100, 0x10020200)
    stop = 0x52551A78
    rows = []

    for parsed in (1, 3, 0xFFF):
        machine = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        machine.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_A15)
        machine.mem_map(namespace.RTOS_BASE, (len(rtos) + 0xFFF) & ~0xFFF)
        machine.mem_map(0x10000000, 0x60000)
        machine.mem_write(namespace.RTOS_BASE, rtos)
        machine.mem_write(cell, pack("<I", text))
        machine.mem_write(text, b"1\0")
        captured = []

        def return_from_service(uc, value=0):
            uc.reg_write(UC_ARM_REG_R0, value)
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))

        def hook(uc, address, size, data):
            if address == stop:
                uc.emu_stop()
            elif address == 0x526AED20:
                return_from_service(uc, parsed)
            elif address == 0x52F394EC:
                return_from_service(uc, input_object)
            elif address == 0x530FCED4:
                return_from_service(uc)
            elif address == 0x52F450E0:
                captured.append((uc.reg_read(UC_ARM_REG_R1),
                                 uc.reg_read(UC_ARM_REG_R2)))
                return_from_service(uc)

        machine.hook_add(UC_HOOK_CODE, hook)
        machine.reg_write(UC_ARM_REG_SP, stack)
        machine.reg_write(UC_ARM_REG_FP, frame)
        machine.reg_write(UC_ARM_REG_LR, 0x1004F000)
        machine.reg_write(UC_ARM_REG_R2, cell)
        machine.emu_start(0x52551D0C, stop, count=300)
        require(machine.reg_read(UC_ARM_REG_PC) == stop, "claim argument caller return")
        require(captured == [(input_object, (parsed << 20) & 0xFFFFFFFF)],
                "claim argument scaling")
        rows.append((parsed, captured[0][1]))

    return {
        "executed_cases": len(rows),
        "numeric_argument_left_shift_bits": 20,
        "claim_derived_right_shift_bits": 9,
        "combined_argument_to_derived_shift_bits": 11,
        "input_object_forwarded_unchanged": True,
        "scope": (
            "Original caller slice and claim helper. The power-of-two relation is confirmed; "
            "capacity units and physical backing remain an inference."
        ),
    }


def probe_extra_drive_slot_lifecycle(rtos):
    """Execute the original claim/release helpers on synthetic slot state."""
    from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_ARM, Uc
    from unicorn.arm_const import (UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0,
                                   UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_SP,
                                   UC_CPU_ARM_CORTEX_A15)

    context, stack, stop = 0x10020000, 0x1004E000, 0x1004F000
    fields = (0x18, 0x24, 0x28)

    def execute(start, initial, first=0, second=0):
        machine = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        machine.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_A15)
        machine.mem_map(namespace.RTOS_BASE, (len(rtos) + 0xFFF) & ~0xFFF)
        machine.mem_map(0x10000000, 0x60000)
        machine.mem_write(namespace.RTOS_BASE, rtos)
        for offset, value in zip(fields, initial):
            machine.mem_write(context + offset, pack("<I", value))

        def stop_at_return(uc, address, size, data):
            if address == stop:
                uc.emu_stop()

        machine.hook_add(UC_HOOK_CODE, stop_at_return)
        machine.reg_write(UC_ARM_REG_R0, context)
        machine.reg_write(UC_ARM_REG_R1, first)
        machine.reg_write(UC_ARM_REG_R2, second)
        machine.reg_write(UC_ARM_REG_SP, stack)
        machine.reg_write(UC_ARM_REG_LR, stop)
        machine.emu_start(start, stop, count=100)
        require(machine.reg_read(UC_ARM_REG_PC) == stop, "slot lifecycle return")
        values = tuple(unpack_from("<I", machine.mem_read(context + offset, 4))[0]
                       for offset in fields)
        return machine.reg_read(UC_ARM_REG_R0), values

    object_value, scaled_value = 0x10030000, 0x12300000
    empty_claim = execute(0x53298400, (0, 0, 0), object_value, scaled_value)
    occupied = (0x11111111, 0x10031000, 0x22200000)
    occupied_claim = execute(0x53298400, occupied, object_value, scaled_value)
    occupied_release = execute(0x53298428, occupied)
    empty_release = execute(0x53298428, (0, 0, 0))

    require(empty_claim == (1, (scaled_value >> 9, object_value, scaled_value)),
            "empty slot claim")
    require(occupied_claim == (0, occupied), "occupied slot preservation")
    require(occupied_release == (1, (0, 0, 0)), "occupied slot release")
    require(empty_release == (0, (0, 0, 0)), "empty slot release")
    return {
        "executed_cases": 4,
        "empty_claim_succeeds_and_sets_three_fields": True,
        "occupied_claim_fails_without_mutation": True,
        "occupied_release_succeeds_and_clears_three_fields": True,
        "empty_release_reports_no_change": True,
    }


def probe_extra_drive_cleanup_lifecycle(rtos):
    """Execute cleanup with failing and succeeding modeled manager results."""
    from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_ARM, Uc
    from unicorn.arm_const import (UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0,
                                   UC_ARM_REG_SP, UC_CPU_ARM_CORTEX_A15)

    holder, file_object, vtable = 0x10010000, 0x10010100, 0x10010200
    table, context, cleanup_service = 0x10011000, 0x10012000, 0x10013000
    stack, stop = 0x1004E000, 0x1004F000
    initial = (0x11111111, 0x10030000, 0x22200000)
    rows = []

    for cleanup_result in (0, 1):
        machine = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        machine.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_A15)
        machine.mem_map(namespace.RTOS_BASE, (len(rtos) + 0xFFF) & ~0xFFF)
        machine.mem_map(0x10000000, 0x60000)
        machine.mem_write(namespace.RTOS_BASE, rtos)
        machine.mem_write(holder + 0x14, pack("<I", file_object))
        machine.mem_write(file_object, pack("<I", vtable))
        machine.mem_write(vtable + 0x18, pack("<I", cleanup_service))
        machine.mem_write(table + 4 + 5 * 4, pack("<I", context))
        for offset, value in zip((0x18, 0x24, 0x28), initial):
            machine.mem_write(context + offset, pack("<I", value))

        def return_from_service(uc, value):
            uc.reg_write(UC_ARM_REG_R0, value)
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))

        def hook(uc, address, size, data):
            if address == stop:
                uc.emu_stop()
            elif address == 0x52F3F764:
                return_from_service(uc, holder)
            elif address == cleanup_service:
                return_from_service(uc, cleanup_result)
            elif address == 0x5327F6B0:
                return_from_service(uc, table)

        machine.hook_add(UC_HOOK_CODE, hook)
        machine.reg_write(UC_ARM_REG_SP, stack)
        machine.reg_write(UC_ARM_REG_LR, stop)
        machine.emu_start(0x52F451CC, stop, count=300)
        require(machine.reg_read(UC_ARM_REG_PC) == stop, "cleanup lifecycle return")
        values = tuple(unpack_from("<I", machine.mem_read(context + offset, 4))[0]
                       for offset in (0x18, 0x24, 0x28))
        rows.append((cleanup_result, machine.reg_read(UC_ARM_REG_R0), values))

    require(rows == [(0, 0, initial), (1, 1, (0, 0, 0))],
            "cleanup lifecycle outcomes")
    return {
        "executed_cases": 2,
        "manager_failure_preserves_claim": True,
        "manager_success_reaches_original_release": True,
        "successful_cleanup_clears_three_fields": True,
    }


def probe_extra_drive_service_binding(rtos):
    """Run the manager constructor and bind gate/transfer virtual slots."""
    from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_ARM, Uc
    from unicorn.arm_const import (UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0,
                                   UC_ARM_REG_SP, UC_CPU_ARM_CORTEX_A15)

    object_address, stack, stop = 0x10020000, 0x1004E000, 0x1004F000
    machine = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    machine.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_A15)
    machine.mem_map(namespace.RTOS_BASE, (len(rtos) + 0xFFF) & ~0xFFF)
    machine.mem_map(0x10000000, 0x60000)
    machine.mem_write(namespace.RTOS_BASE, rtos)

    def hook(uc, address, size, data):
        if address == stop:
            uc.emu_stop()
        elif address == 0x52F51790:
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))

    machine.hook_add(UC_HOOK_CODE, hook)
    machine.reg_write(UC_ARM_REG_R0, object_address)
    machine.reg_write(UC_ARM_REG_SP, stack)
    machine.reg_write(UC_ARM_REG_LR, stop)
    machine.emu_start(0x52F4E66C, stop, count=300)
    require(machine.reg_read(UC_ARM_REG_PC) == stop, "manager constructor return")
    primary = unpack_from("<I", machine.mem_read(object_address, 4))[0]
    secondary = unpack_from("<I", machine.mem_read(object_address + 4, 4))[0]
    zeroed = [unpack_from("<I", machine.mem_read(object_address + offset, 4))[0]
              for offset in range(8, 0x30, 4)]
    require(primary == 0x53901308 and secondary == 0x539013B0,
            "manager constructor vtables")
    require(zeroed == [0] * len(zeroed), "manager constructor state")

    expected = {
        0x14: 0x52F50144,
        0x18: 0x52F4F714,
        0x20: 0x52F50398,
        0x24: 0x52F50864,
        0x28: 0x52F4E7B4,
        0x2C: 0x52F4E8A0,
        0x34: 0x52F50A78,
        0x84: 0x52F4FE18,
    }
    actual = {offset: unpack_from("<I", rtos, primary - namespace.RTOS_BASE + offset)[0]
              for offset in expected}
    require(actual == expected, "manager gate and transfer vslots")
    return {
        "executed_constructors": 1,
        "constructor_state_words_zeroed": len(zeroed),
        "gate_and_transfer_use_same_manager_vtable": True,
        "bound_vslots": ["followup_0x14", "cleanup_0x18", "open_0x20", "close_0x24",
                         "read_0x28", "transfer_0x2c", "size_0x34", "prepare_0x84"],
        "scope": "Original constructor and ROM vtable entries; backend device effects are modeled.",
    }


def probe_extra_drive_manager_transitions(rtos):
    """Execute three manager methods with modeled backend state transitions."""
    from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_ARM, Uc
    from unicorn.arm_const import (UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0,
                                   UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
                                   UC_ARM_REG_SP, UC_CPU_ARM_CORTEX_A15)

    manager, mapper = 0x10020000, 0x10021000
    active_table, busy_table = 0x10022000, 0x10023000
    backend, backend_vtable = 0x10024000, 0x10025000
    key, error, stack, stop = 0x10026000, 0x10027000, 0x1004E000, 0x1004F000
    backend_slots = {0x20: 0x10028020, 0x24: 0x10028024,
                     0x28: 0x10028028, 0x80: 0x10028080}
    names = {value: f"backend_{offset:02x}" for offset, value in backend_slots.items()}

    def execute(start, active):
        machine = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        machine.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_A15)
        machine.mem_map(namespace.RTOS_BASE, (len(rtos) + 0xFFF) & ~0xFFF)
        machine.mem_map(0x10000000, 0x60000)
        machine.mem_write(namespace.RTOS_BASE, rtos)
        machine.mem_write(manager + 8, pack("<I", mapper))
        machine.mem_write(manager + 0x18, pack("<I", active_table))
        machine.mem_write(manager + 0x2C, pack("<I", busy_table))
        machine.mem_write(active_table, pack("<I", backend))
        machine.mem_write(busy_table, pack("<I", 0))
        machine.mem_write(backend, pack("<I", backend_vtable))
        for offset, address in backend_slots.items():
            machine.mem_write(backend_vtable + offset, pack("<I", address))
        machine.mem_write(key, b"X\0")
        machine.mem_write(error, pack("<I", 0xFFFFFFFF))
        events = []

        def return_from_service(uc, value=0):
            uc.reg_write(UC_ARM_REG_R0, value)
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))

        def hook(uc, address, size, data):
            if address == stop:
                uc.emu_stop()
            elif address in names:
                events.append(names[address])
                return_from_service(uc, 1)
            elif address == 0x52F52744:
                return_from_service(uc, active)
            elif address == 0x52F52554:
                return_from_service(uc, 0)
            elif address == 0x52F52674:
                return_from_service(uc, 1)
            elif address == 0x52F52630:
                return_from_service(uc, backend)
            elif address in (0x52F4FD70, 0x52F4E750, 0x530F1A68, 0x530F1BBC,
                             0x52F500F8, 0x52F526F4):
                return_from_service(uc)

        machine.hook_add(UC_HOOK_CODE, hook)
        machine.reg_write(UC_ARM_REG_R0, manager)
        machine.reg_write(UC_ARM_REG_R1, key)
        machine.reg_write(UC_ARM_REG_R2, error)
        machine.reg_write(UC_ARM_REG_R3, error)
        machine.reg_write(UC_ARM_REG_SP, stack)
        machine.reg_write(UC_ARM_REG_LR, stop)
        machine.emu_start(start, stop, count=1000)
        require(machine.reg_read(UC_ARM_REG_PC) == stop, "manager transition return")
        return machine.reg_read(UC_ARM_REG_R0), events, unpack_from(
            "<I", machine.mem_read(active_table, 4))[0]

    rows = {
        "followup_inactive": execute(0x52F50144, 0),
        "followup_active": execute(0x52F50144, 1),
        "cleanup_active": execute(0x52F4F714, 1),
        "prepare_inactive": execute(0x52F4FE18, 0),
        "prepare_active": execute(0x52F4FE18, 1),
    }
    require(rows["followup_inactive"][:2] == (1, ["backend_20", "backend_24"]),
            "inactive followup backend sequence")
    require(rows["followup_active"][:2] == (1, []), "active followup short circuit")
    require(rows["cleanup_active"] == (1, ["backend_28"], 0),
            "active cleanup backend sequence")
    require(rows["prepare_inactive"][:2] == (1, ["backend_80"]),
            "inactive prepare backend sequence")
    require(rows["prepare_active"][:2] == (
        1, ["backend_28", "backend_80", "backend_24"]),
        "active prepare backend sequence")
    return {
        "executed_cases": len(rows),
        "followup_inactive_backend_sequence": rows["followup_inactive"][1],
        "followup_active_backend_sequence": rows["followup_active"][1],
        "cleanup_active_backend_sequence": rows["cleanup_active"][1],
        "prepare_inactive_backend_sequence": rows["prepare_inactive"][1],
        "prepare_active_backend_sequence": rows["prepare_active"][1],
        "cleanup_success_clears_active_table_entry": True,
        "scope": (
            "Original manager methods with modeled mapper, lock and backend returns. The sequences "
            "support attach/detach/reinitialize-like roles but do not prove physical device effects."
        ),
    }


def probe_extra_drive_registered_volume_binding(rtos):
    """Join provider slot 5 to the factory record and backend selector."""
    from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_ARM, Uc
    from unicorn.arm_const import (UC_ARM_REG_FP, UC_ARM_REG_LR, UC_ARM_REG_PC,
                                   UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2,
                                   UC_ARM_REG_R3, UC_ARM_REG_R4, UC_ARM_REG_R5,
                                   UC_ARM_REG_SL, UC_ARM_REG_SP,
                                   UC_CPU_ARM_CORTEX_A15)

    provider, descriptor = 0x10010000, 0x10011000
    factory, manager, manager_vtable = 0x10012000, 0x10013000, 0x10014000
    volume_manager, records = 0x10015000, 0x10016000
    file_system, route_table = 0x10018000, 0x10019000
    holder, input_object = 0x1001A000, 0x1001B000
    fat_backend, exfat_backend, virtual_backend = 0x1001C000, 0x1001D000, 0x1001E000
    prepare_service, followup_service = 0x10020000, 0x10020100
    stack, frame, stop = 0x1004C000, 0x1004D000, 0x1004F000
    hidden_selector = 0x53CAC4C8
    w_letter = 0x539014A0
    exfat_threshold = 0x0403FFFF
    cases = []

    def execute(scaled_value):
        machine = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        machine.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_A15)
        machine.mem_map(namespace.RTOS_BASE, (len(rtos) + 0xFFF) & ~0xFFF)
        machine.mem_map(0x10000000, 0x60000)
        machine.mem_write(namespace.RTOS_BASE, rtos)
        machine.mem_write(provider + 4 + 5 * 4, pack("<I", descriptor))
        machine.mem_write(factory + 4, pack("<I", volume_manager))
        machine.mem_write(volume_manager + 0x14, pack("<I", records))
        machine.mem_write(volume_manager + 0x20, pack("<I", 12))
        for index in range(11):
            machine.mem_write(records + 0x18 * index, pack("<I", 0x11000000 + index * 4))
        machine.mem_write(holder + 0x14, pack("<I", manager))
        machine.mem_write(manager, pack("<I", manager_vtable))
        machine.mem_write(manager_vtable + 0x14, pack("<I", followup_service))
        machine.mem_write(manager_vtable + 0x84, pack("<I", prepare_service))
        machine.mem_write(file_system + 8, pack("<I", volume_manager))
        machine.mem_write(file_system + 0x0C, pack("<I", fat_backend))
        machine.mem_write(file_system + 0x10, pack("<I", exfat_backend))
        machine.mem_write(file_system + 0x14, pack("<I", virtual_backend))
        machine.mem_write(file_system + 0x18, pack("<I", route_table))

        def read_word(address):
            return unpack_from("<I", machine.mem_read(address, 4))[0]

        def return_from_service(uc, value=0):
            uc.reg_write(UC_ARM_REG_R0, value)
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))

        def hook(uc, address, size, data):
            if address in (stop, 0x52F514A8):
                uc.emu_stop()
            elif address == 0x52F13E70:
                return_from_service(uc, uc.reg_read(UC_ARM_REG_R0))
            elif address == 0x5327F6B0:
                return_from_service(uc, provider)
            elif address == 0x530FDFC4:
                require(uc.reg_read(UC_ARM_REG_R0) != 0, "factory assertion")
                return_from_service(uc)
            elif address == 0x52F3F764:
                return_from_service(uc, holder)
            elif address in (prepare_service, followup_service):
                return_from_service(uc, 1)

        machine.hook_add(UC_HOOK_CODE, hook)

        def run(start, args=(), fragment=False):
            for register in (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2,
                             UC_ARM_REG_R3):
                machine.reg_write(register, 0)
            for register, value in zip((UC_ARM_REG_R0, UC_ARM_REG_R1,
                                        UC_ARM_REG_R2, UC_ARM_REG_R3), args):
                machine.reg_write(register, value)
            machine.reg_write(UC_ARM_REG_SP, stack)
            machine.reg_write(UC_ARM_REG_FP, frame)
            machine.reg_write(UC_ARM_REG_LR, stop)
            if fragment:
                machine.reg_write(UC_ARM_REG_R4, factory)
                machine.reg_write(UC_ARM_REG_R5, 0)
                machine.reg_write(UC_ARM_REG_SL, 0)
            machine.emu_start(start, stop + 4, count=5000)
            expected = 0x52F514A8 if fragment else stop
            require(machine.reg_read(UC_ARM_REG_PC) == expected,
                    "registered-volume execution return")
            return machine.reg_read(UC_ARM_REG_R0)

        run(0x532983C8, (descriptor,))
        require(machine.mem_read(descriptor + 0x14, 1)[0] == 5,
                "extra-drive descriptor kind")
        run(0x52F51458, fragment=True)
        record = records + 11 * 0x18
        require(read_word(record) == descriptor, "extra-drive record descriptor")
        require(machine.mem_read(record + 4, 1) == machine.mem_read(w_letter, 1),
                "extra-drive record letter")
        require(machine.mem_read(hidden_selector, 1) == machine.mem_read(record + 4, 1),
                "hidden selector and registered volume")

        claimed = run(0x52F450E0, (0, input_object, scaled_value))
        require(claimed == 1, "registered-volume claim")
        derived = scaled_value >> 9
        require(read_word(descriptor + 0x18) == derived,
                "registered-volume derived value")
        require(read_word(descriptor + 0x24) == input_object,
                "registered-volume object value")
        require(read_word(descriptor + 0x28) == scaled_value,
                "registered-volume scaled value")

        run(0x52F4FD70, (file_system, hidden_selector))
        selected = read_word(route_table + 11 * 4)
        require(selected == fat_backend, "claimed extra-drive FAT route")
        run(0x53298428, (descriptor,))
        run(0x52F4FD70, (file_system, hidden_selector))
        released = read_word(route_table + 11 * 4)
        require(released == fat_backend, "released extra-drive FAT route")
        return derived, selected, released

    for value in (0, 0x12300000, 0xFFFFFFFF):
        cases.append(execute(value))
    maximum_derived = 0xFFFFFFFF >> 9
    require(maximum_derived < exfat_threshold, "extra-drive route bound")
    require(all(row[1:] == (fat_backend, fat_backend) for row in cases),
            "extra-drive backend selection cases")
    return {
        "executed_claim_values": len(cases),
        "factory_record_index": 11,
        "provider_slot_index": 5,
        "descriptor_kind": 5,
        "factory_registration_and_claim_use_same_descriptor": True,
        "hidden_selector_matches_registered_record": True,
        "maximum_claim_derived_value": maximum_derived,
        "exfat_selector_threshold": exfat_threshold,
        "all_u32_claim_values_below_exfat_threshold": True,
        "claimed_and_released_backend": "FatFileSystem",
        "scope": (
            "Original descriptor constructor, factory registration slice, provider getter, "
            "claim/release helpers and FileSystem selector. The selector text is omitted; "
            "physical medium, mount success and on-camera behavior remain unverified."
        ),
    }


def verify(decoded):
    rtos = namespace._rtos(decoded)
    rows = namespace._path_rows(rtos)
    paths = dict(rows)
    aligned = set(namespace._aligned_pointer_references(rtos, paths))
    immediate = {value for _, _, value in namespace._mov_pairs(rtos, paths)}
    residual = set(paths) - aligned - immediate
    all_pairs = all_mov_pairs(rtos)
    all_thumb_pairs = thumb_mov_pairs(rtos)
    counts = Counter()
    specifiers = Counter()
    interior = Counter()
    for address in residual:
        path = paths[address]
        drive = chr(path[0])
        found = FORMAT_RE.findall(path)
        counts[(drive, "format_templates" if found else "fixed_literals")] += 1
        specifiers[drive] += len(found)
        interior[drive] += any(address < value < address + len(path)
                               for _, _, value in all_pairs)

    shape = {
        drive: {
            "format_templates": counts[(drive, "format_templates")],
            "fixed_literals": counts[(drive, "fixed_literals")],
            "format_specifiers": specifiers[drive],
            "paths_with_interior_movw_movt_value": interior[drive],
        }
        for drive in sorted({chr(paths[address][0]) for address in residual})
    }
    interior_rows = {}
    interior_addresses = {}
    for address in residual:
        path = paths[address]
        references = [(low, high, value) for low, high, value in all_pairs
                      if address < value < address + len(path)]
        if not references:
            continue
        drive = chr(path[0])
        values = {value for _, _, value in references}
        require(len(values) == 1, "one interior token per residual path")
        token_address = values.pop()
        token_bytes = address + len(path) - token_address
        require(rtos[token_address - namespace.RTOS_BASE + token_bytes] == 0,
                "interior token terminator")
        targets = Counter(_next_call_target(rtos, high) for _, high, _ in references)
        if drive == "C":
            require(targets == {0x533C105C: 3, 0x526AC3CC: 1},
                    "C tail-token calls")
            roles = {"bounded_length_calls": 3, "other_string_calls": 1}
        elif drive == "I":
            require(targets == {0x52F5972C: 1, 0x526AC5E8: 1},
                    "I tail-token calls")
            roles = {"registration_calls": 1, "exact_comparison_calls": 1}
        else:
            raise ValueError("drive path residuals: unexpected interior-token drive")
        interior_rows[drive] = {
            "path_literals": 1,
            "token_bytes": token_bytes,
            "movw_movt_references": len(references),
            "token_is_nul_terminated_path_tail": True,
            **roles,
        }
        interior_addresses[drive] = token_address

    fixed = {address for address in residual if not FORMAT_RE.findall(paths[address])}
    pc_relative = _pc_relative_reference_counts(rtos, fixed)
    fixed_audit = {}
    for address in sorted(fixed):
        drive = chr(paths[address][0])
        pointer = pack("<I", address)
        fixed_audit[drive] = {
            "literal_count": 1,
            "unaligned_or_aligned_pointer_words": sum(
                rtos[offset:offset + 4] == pointer for offset in range(len(rtos) - 3)),
            "exact_a32_movw_movt": sum(value == address for _, _, value in all_pairs),
            "a32_pc_relative_add_sub": pc_relative[address],
        }

    i_templates = sorted(address for address in residual
                         if paths[address].startswith(b"I:") and FORMAT_RE.findall(paths[address]))
    require(len(i_templates) == 4, "I format template count")
    i_extensions = [paths[address].rsplit(b".", 1)[1] for address in i_templates]
    i_shape = {
        "template_count": len(i_templates),
        "one_directory_component": sum(path.count(b"\\") == 2
                                       for address, path in rows if address in i_templates),
        "exact_four_digit_decimal_specifier": sum(FORMAT_RE.findall(paths[address]) == [b"%04d"]
                                                   for address in i_templates),
        "three_byte_extension": sum(len(value) == 3 for value in i_extensions),
        "extension_family_sizes": sorted(Counter(i_extensions).values()),
        "template_length_distribution": dict(sorted(Counter(
            str(len(paths[address])) for address in i_templates).items())),
    }
    i_pc_relative = _pc_relative_reference_counts(rtos, set(i_templates))
    i_thumb_pc_relative = _thumb_pc_relative_reference_counts(rtos, set(i_templates))
    i_relative_words, i_relative_halfword_rows = _relative_reference_counts(
        rtos, set(i_templates))
    i_relative_zero_padding = sum(value == 0 and address + bias == target
                                  for address, bias, value, target
                                  in i_relative_halfword_rows)
    i_relative_printable = sum(all(0x20 <= byte <= 0x7E
                                   for byte in pack("<h", value))
                               for _, _, value, _ in i_relative_halfword_rows)
    i_relative_unclassified = (len(i_relative_halfword_rows)
                               - i_relative_zero_padding - i_relative_printable)
    i_a32_pairs = Counter(value for _, _, value in all_pairs if value in i_templates)
    i_thumb_pairs = Counter(value for _, _, value in all_thumb_pairs if value in i_templates)
    i_pointer_words = Counter()
    for address in i_templates:
        pattern = pack("<I", address)
        offset = 0
        while True:
            offset = rtos.find(pattern, offset)
            if offset < 0:
                break
            i_pointer_words[address] += 1
            offset += 1
    i_audit = {
        "template_count": len(i_templates),
        "unaligned_or_aligned_pointer_words": sum(i_pointer_words.values()),
        "exact_a32_movw_movt": sum(i_a32_pairs.values()),
        "exact_thumb2_movw_movt": sum(i_thumb_pairs.values()),
        "a32_pc_relative_add_sub": sum(i_pc_relative.values()),
        "thumb_pc_relative_adr": sum(i_thumb_pc_relative.values()),
        "aligned_self_relative_u32_entries": sum(i_relative_words.values()),
        "aligned_self_relative_s16_candidates": len(i_relative_halfword_rows),
        "s16_candidates_that_are_immediate_zero_padding": i_relative_zero_padding,
        "s16_candidates_that_are_printable_ascii_bytes": i_relative_printable,
        "unclassified_s16_candidates": i_relative_unclassified,
    }
    i_audit["templates_with_any_audited_reference"] = sum(any((
        i_pointer_words[address], i_a32_pairs[address], i_thumb_pairs[address],
        i_pc_relative[address], i_thumb_pc_relative[address],
        i_relative_words[address],
    )) for address in i_templates)
    i_string_pool = _probe_i_string_pool_context(rtos, rows, all_thumb_pairs, residual)

    extra_path = next(address for address, path in rows if path[0] == ord("W"))
    result = {
        "source": "verified K-3 Mark III 2.20 decoded image; firmware bytes are not distributed",
        "paths_outside_two_direct_reference_censuses": len(residual),
        "by_drive_and_literal_shape": shape,
        "paths_with_interior_movw_movt_value": sum(interior.values()),
        "interior_tail_tokens": interior_rows,
        "interior_tail_token_compare_probe": _probe_tail_token_compare(
            rtos, interior_addresses["I"], interior_rows["I"]["token_bytes"]),
        "fixed_literal_reference_audit": fixed_audit,
        "I_format_template_shape": i_shape,
        "I_full_template_reference_audit": i_audit,
        "I_string_pool_context_probe": i_string_pool,
        "thumb_reference_positive_control": _probe_nearby_thumb_literal(
            rtos, [(address, address + len(path)) for address, path in rows],
            all_thumb_pairs),
        "single_extra_drive_transfer_probe": probe_extra_drive_transfer(rtos, extra_path),
        "extra_drive_normal_gate_probe": probe_extra_drive_normal_gate(rtos, extra_path),
        "extra_drive_gate_helper_probe": probe_extra_drive_gate_helper(rtos),
        "extra_drive_claim_argument_flow_probe": probe_extra_drive_claim_argument_flow(rtos),
        "extra_drive_slot_lifecycle_probe": probe_extra_drive_slot_lifecycle(rtos),
        "extra_drive_cleanup_lifecycle_probe": probe_extra_drive_cleanup_lifecycle(rtos),
        "extra_drive_service_binding_probe": probe_extra_drive_service_binding(rtos),
        "extra_drive_manager_transition_probe": probe_extra_drive_manager_transitions(rtos),
        "extra_drive_registered_volume_probe": probe_extra_drive_registered_volume_binding(rtos),
        "scope": (
            "Counts, direct A32 reference forms and modeled argument flow only. Interior references "
            "are independently terminated tail tokens, not references to whole path templates. "
            "The I audit covers exact pointer, A32/Thumb-2 immediate, PC-relative ADR and common "
            "aligned self-relative table forms; it still does not exclude multi-step arithmetic, "
            "runtime formatting or indirect consumers. No path text, file content, extracted resource or camera/storage "
            "operation is included."
        ),
    }
    require(len(residual) == 22, "residual path count")
    require(shape == {
        "A": {"format_templates": 0, "fixed_literals": 1, "format_specifiers": 0,
              "paths_with_interior_movw_movt_value": 0},
        "C": {"format_templates": 16, "fixed_literals": 1, "format_specifiers": 18,
              "paths_with_interior_movw_movt_value": 1},
        "I": {"format_templates": 4, "fixed_literals": 0, "format_specifiers": 4,
              "paths_with_interior_movw_movt_value": 1},
    }, "literal shapes")
    require(interior_rows == {
        "C": {"path_literals": 1, "token_bytes": 4, "movw_movt_references": 4,
              "token_is_nul_terminated_path_tail": True, "bounded_length_calls": 3,
              "other_string_calls": 1},
        "I": {"path_literals": 1, "token_bytes": 3, "movw_movt_references": 2,
              "token_is_nul_terminated_path_tail": True, "registration_calls": 1,
              "exact_comparison_calls": 1},
    }, "interior tail token roles")
    require(fixed_audit == {
        "A": {"literal_count": 1, "unaligned_or_aligned_pointer_words": 0,
              "exact_a32_movw_movt": 0, "a32_pc_relative_add_sub": 0},
        "C": {"literal_count": 1, "unaligned_or_aligned_pointer_words": 0,
              "exact_a32_movw_movt": 0, "a32_pc_relative_add_sub": 0},
    }, "fixed literal direct references")
    require(i_shape == {
        "template_count": 4,
        "one_directory_component": 4,
        "exact_four_digit_decimal_specifier": 4,
        "three_byte_extension": 4,
        "extension_family_sizes": [1, 3],
        "template_length_distribution": {"18": 2, "19": 1, "20": 1},
    }, "I format template shape")
    require(i_audit == {
        "template_count": 4,
        "unaligned_or_aligned_pointer_words": 0,
        "exact_a32_movw_movt": 0,
        "exact_thumb2_movw_movt": 0,
        "a32_pc_relative_add_sub": 0,
        "thumb_pc_relative_adr": 0,
        "aligned_self_relative_u32_entries": 0,
        "aligned_self_relative_s16_candidates": 6,
        "s16_candidates_that_are_immediate_zero_padding": 3,
        "s16_candidates_that_are_printable_ascii_bytes": 3,
        "unclassified_s16_candidates": 0,
        "templates_with_any_audited_reference": 0,
    }, "I full-template reference audit")
    require(result["extra_drive_normal_gate_probe"]["nonzero_gate_service_sequence"] == [
        "source_open", "source_size", "source_read", "source_close",
        "extra_open", "extra_transfer", "extra_close",
    ], "normal extra-drive branch")
    require(result["extra_drive_gate_helper_probe"]["return_values"] == [0, 0, 0, 7],
            "extra-drive gate helper")
    require(result["extra_drive_claim_argument_flow_probe"] == {
        "executed_cases": 3,
        "numeric_argument_left_shift_bits": 20,
        "claim_derived_right_shift_bits": 9,
        "combined_argument_to_derived_shift_bits": 11,
        "input_object_forwarded_unchanged": True,
        "scope": (
            "Original caller slice and claim helper. The power-of-two relation is confirmed; "
            "capacity units and physical backing remain an inference."
        ),
    }, "extra-drive claim argument flow")
    require(result["extra_drive_slot_lifecycle_probe"][
        "occupied_release_succeeds_and_clears_three_fields"], "extra-drive slot release")
    require(result["extra_drive_cleanup_lifecycle_probe"][
        "manager_success_reaches_original_release"], "extra-drive cleanup release")
    require(result["extra_drive_service_binding_probe"][
        "gate_and_transfer_use_same_manager_vtable"], "extra-drive manager binding")
    require(result["extra_drive_manager_transition_probe"][
        "prepare_active_backend_sequence"] == ["backend_28", "backend_80", "backend_24"],
            "extra-drive active prepare sequence")
    require(result["extra_drive_registered_volume_probe"] == {
        "executed_claim_values": 3,
        "factory_record_index": 11,
        "provider_slot_index": 5,
        "descriptor_kind": 5,
        "factory_registration_and_claim_use_same_descriptor": True,
        "hidden_selector_matches_registered_record": True,
        "maximum_claim_derived_value": 0x7FFFFF,
        "exfat_selector_threshold": 0x0403FFFF,
        "all_u32_claim_values_below_exfat_threshold": True,
        "claimed_and_released_backend": "FatFileSystem",
        "scope": (
            "Original descriptor constructor, factory registration slice, provider getter, "
            "claim/release helpers and FileSystem selector. The selector text is omitted; "
            "physical medium, mount success and on-camera behavior remain unverified."
        ),
    }, "extra-drive registered volume binding")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("decoded", type=Path, help="local decoded.bin (not distributed)")
    parser.add_argument("--compare", type=Path, help="compare with public aggregate JSON")
    args = parser.parse_args()
    result = verify(args.decoded.read_bytes())
    if args.compare:
        require(result == json.loads(args.compare.read_text(encoding="utf-8")),
                "published aggregate comparison")
        print("K-3 III 2.20 residual drive-path evidence matched")
    else:
        print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()

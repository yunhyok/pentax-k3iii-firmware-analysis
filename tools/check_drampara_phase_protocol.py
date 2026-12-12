"""Verify the M0 five-stage DRAM setup command/status encoding.

The genuine Thumb helper runs against a RAM-backed status register.  Synthetic
status sequences expose its two-read polling order; no physical training or
controller-specific phase name is inferred.
"""
from hashlib import sha256
from struct import pack

from check_parameter_records import IMAGE, record, require

M0_BASE = 0x3FFE0300
START, STOP = 0x3FFE360C, 0x1000F000
TARGET = 0x58820000
STATUS = TARGET + 0x8C08
COMMAND_SITES = (0x3FFE3616, 0x3FFE362C, 0x3FFE3642, 0x3FFE3658, 0x3FFE366E)
SUCCESS_READ_SITES = (0x3FFE3620, 0x3FFE3638, 0x3FFE364E, 0x3FFE3664, 0x3FFE367A)
ERROR_READ_SITES = (0x3FFE361A, 0x3FFE3632, 0x3FFE3648, 0x3FFE365E, 0x3FFE3674)
COMMANDS = tuple((stage << 4) | 1 for stage in range(5))
SUCCESSES = tuple(stage << 4 for stage in range(5))
ERRORS = tuple((stage << 4) | 0x100 for stage in range(5))


def trial(blob, plans, count=50000):
    from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_THUMB, Uc
    from unicorn.arm_const import (UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0,
                                   UC_ARM_REG_R2, UC_ARM_REG_SP)

    core = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    for start, size in ((0x3FFE0000, 0x20000), (0x10000000, 0x10000),
                        (TARGET, 0x20000)):
        core.mem_map(start, size)
    core.mem_write(M0_BASE, blob)
    core.reg_write(UC_ARM_REG_SP, 0x1000D000)
    core.reg_write(UC_ARM_REG_LR, STOP | 1)
    core.reg_write(UC_ARM_REG_R0, TARGET)
    queues = [list(row) for row in plans]
    commands, reads = [], []
    phase = [-1]

    def code_hook(em, pc, size, user):
        if pc in COMMAND_SITES:
            phase[0] += 1
            commands.append(em.reg_read(UC_ARM_REG_R2))
            return
        if pc not in SUCCESS_READ_SITES and pc not in ERROR_READ_SITES:
            return
        require(0 <= phase[0] < 5 and queues[phase[0]], "status plan exhausted")
        value = queues[phase[0]].pop(0)
        em.mem_write(STATUS, pack("<I", value))
        reads.append({"phase": phase[0],
                      "check": "success" if pc in SUCCESS_READ_SITES else "error",
                      "value": hex(value)})

    core.hook_add(UC_HOOK_CODE, code_hook)
    core.emu_start(START | 1, STOP, count=count)
    completed = core.reg_read(UC_ARM_REG_PC) == STOP
    return {"completed": completed,
            "return_value": hex(core.reg_read(UC_ARM_REG_R0)) if completed else None,
            "commands": commands, "reads": reads,
            "remaining_statuses": sum(map(len, queues)),
            "stop_pc": hex(core.reg_read(UC_ARM_REG_PC))}


def verify(decoded: bytes) -> dict:
    require(sha256(decoded).hexdigest() == IMAGE, "decoded image SHA-256")
    m0 = record(decoded, 0x4A8, b"M0", 3, 92164, slot=0)
    rows = {}

    direct = trial(m0, [[value] for value in SUCCESSES])
    require(direct["completed"] and direct["return_value"] == "0x0" and
            direct["commands"] == list(COMMANDS) and len(direct["reads"]) == 5 and
            direct["remaining_statuses"] == 0, "direct success protocol")
    rows["direct_success"] = {"return_value": direct["return_value"],
                              "status_reads": len(direct["reads"])}

    stable_errors, noise, first_only, second_sample = [], [], [], []
    for stage in range(5):
        plans = [[value] for value in SUCCESSES]
        plans[stage] = [ERRORS[stage], ERRORS[stage]]
        result = trial(m0, plans)
        require(result["completed"] and result["return_value"] == "0xffffffff" and
                result["commands"] == list(COMMANDS) and len(result["reads"]) == 6 and
                result["remaining_statuses"] == 0, "stable error protocol")
        stable_errors.append({"phase": stage, "status_reads": len(result["reads"])})

        wrong = SUCCESSES[(stage + 1) % 5]
        plans = [[value] for value in SUCCESSES]
        plans[stage] = [COMMANDS[stage], COMMANDS[stage], wrong, wrong, SUCCESSES[stage]]
        result = trial(m0, plans)
        require(result["completed"] and result["return_value"] == "0x0" and
                result["commands"] == list(COMMANDS) and len(result["reads"]) == 9 and
                result["remaining_statuses"] == 0, "transient nonterminal protocol")
        noise.append({"phase": stage, "status_reads": len(result["reads"])})

        plans = [[value] for value in SUCCESSES]
        plans[stage] = [ERRORS[stage], SUCCESSES[stage], SUCCESSES[stage]]
        result = trial(m0, plans)
        require(result["completed"] and result["return_value"] == "0x0" and
                len(result["reads"]) == 7 and result["remaining_statuses"] == 0,
                "first-sample-only error protocol")
        first_only.append({"phase": stage, "status_reads": len(result["reads"])})

        plans = [[value] for value in SUCCESSES]
        plans[stage] = [COMMANDS[stage], ERRORS[stage]]
        result = trial(m0, plans)
        require(result["completed"] and result["return_value"] == "0xffffffff" and
                len(result["reads"]) == 6 and result["remaining_statuses"] == 0,
                "second-sample error protocol")
        second_sample.append({"phase": stage, "status_reads": len(result["reads"])})

    # A repeated command echo is neither terminal value.  Bound execution by
    # supplying enough echoes for the chosen instruction count.
    echoes = [COMMANDS[0]] * 400
    persistent = trial(m0, [echoes, [], [], [], []], count=1000)
    require(not persistent["completed"] and persistent["commands"] == [COMMANDS[0]] and
            len(persistent["reads"]) > 100 and persistent["remaining_statuses"] > 0 and
            int(persistent["stop_pc"], 16) in range(0x3FFE361A, 0x3FFE3626, 2),
            "persistent nonterminal polling")

    return {
        "register_offset": "0x8c08",
        "stage_field_bits": "6:4",
        "request_bit": 0,
        "error_bit": 8,
        "commands": [hex(x) for x in COMMANDS],
        "success_statuses": [hex(x) for x in SUCCESSES],
        "error_statuses": [hex(x) for x in ERRORS],
        "command_store_pcs": [hex(x) for x in COMMAND_SITES],
        "success_read_pcs": [hex(x) for x in SUCCESS_READ_SITES],
        "error_read_pcs": [hex(x) for x in ERROR_READ_SITES],
        "completed_cases": 21,
        "direct_success": rows["direct_success"],
        "stable_error_each_phase": stable_errors,
        "transient_nonterminal_each_phase": noise,
        "error_on_first_sample_only": first_only,
        "error_on_second_sample": second_sample,
        "persistent_command_echo": {
            "completed": persistent["completed"],
            "status_reads_before_bound": len(persistent["reads"]),
            "stop_pc": persistent["stop_pc"],
        },
        "scope": "Original M0 five-stage helper with synthetic status sequences in RAM-backed "
                 "MMIO. Bit roles describe software command and comparison encoding only. Phase "
                 "names, controller side effects, timing and live DDR training remain unverified.",
    }

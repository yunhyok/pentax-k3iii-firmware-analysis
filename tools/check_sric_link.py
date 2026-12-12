"""Offline K-3 III 2.20 gyro-filter message experiment with synthetic RAM.

The adapter connects the two in-memory message APIs, not a camera transport.
RTOS records use virtual addresses. Thumb code uses SRIC-relative offsets.
"""
from hashlib import sha256
from struct import pack, unpack

import k3iii_tuning_emulator as fw
from check_peripheral_records import DECODED, RAM, SRIC, require, u32

ACTIVE, STAGED, STATUS = RAM + 0x3930, RAM + 0x393C, RAM + 0xEF6
TYPES = {
    0x538D48E0: "GyroFilterInfoRequest",
    0x538D4A40: "GyroFilterInfoResponse",
    0x538FAAF0: "SrGyroFilterData",
}


class Sric:
    def __init__(self, image):
        from unicorn import (
            UC_ARCH_ARM,
            UC_HOOK_CODE,
            UC_MODE_MCLASS,
            UC_MODE_THUMB,
            Uc,
            arm_const,
        )

        self.reg = arm_const
        self.u = u = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
        u.mem_map(0, len(image))
        u.mem_write(0, image)
        u.mem_map(RAM, 65536)
        self.trace = []
        self.responses = []

        def hook(core, pc, size, user):
            if pc in (0xCA26, 0xCB7E, 0xCAF8, 0x1296C, 0x12860):
                self.trace.append(pc)
            if pc == 0xBE2C:  # snapshot immediately before transport
                p = core.reg_read(arm_const.UC_ARM_REG_R0)
                self.responses.append(bytes(core.mem_read(p, 19)))
                core.reg_write(arm_const.UC_ARM_REG_R0, 0)
                core.reg_write(arm_const.UC_ARM_REG_PC, core.reg_read(arm_const.UC_ARM_REG_LR))

        u.hook_add(UC_HOOK_CODE, hook)

    def run(self, pc, arg=0):
        u, reg = self.u, self.reg
        self.trace.clear()
        u.reg_write(reg.UC_ARM_REG_SP, RAM + 0xF000)
        u.reg_write(reg.UC_ARM_REG_LR, 0x1001)
        u.reg_write(reg.UC_ARM_REG_R0, arg)
        u.emu_start(pc | 1, 0x1000, count=5000)
        require(u.reg_read(reg.UC_ARM_REG_PC) == 0x1000, "SRIC return")
        return u.reg_read(reg.UC_ARM_REG_R0)

    def dispatch(self, message):
        tag, payload = message
        self.responses.clear()
        # Translate the queued RTOS object into the SRIC's unfragmented RAM layout.
        self.u.mem_write(RAM + 0x8000, bytes([tag, 0, len(payload)]) + payload)
        self.u.mem_write(RAM + 0x3668, b"\xa5" * 19)
        require(self.run(0xBB20, RAM + 0x8000) == 0 and len(self.responses) == 1, "dispatch")
        result = self.responses[0]
        require(result[:3] == bytes([tag, 0, 16]), "response header")
        return result[3:]

    def apply(self, words, request):
        # Route all indirect writes to local RAM. No peripheral space mapped.
        slots = (0xBF8, 0xBFC, 0xC60, 0xC64, 0xC7C, 0xC80, 0xC94, 0xC98, 0xB64, 0xB68, 0xC68)
        output = RAM + 0x9000
        for i, off in enumerate(slots):
            self.u.mem_write(RAM + off, pack("<I", output + i * 4))
        self.u.mem_write(output, b"\xa5" * 44)
        # Test both paths. An already set latch skips the copy.
        self.u.mem_write(RAM + 0xF12, b"\x01")
        self.run(0x12986)
        require(self.trace == [0x12860, 0x12860] and
                unpack("<3i", self.u.mem_read(ACTIVE, 12)) == (17, 19, 23), "SRIC latch")
        self.u.mem_write(RAM + 0xF12, b"\0")
        self.run(0x12986)
        require(self.trace == [0x1296C, 0x12860, 0x12860], "SRIC state propagation")
        active = words[:2] if any(words) else (17, 19)
        require(unpack("<3i", self.u.mem_read(ACTIVE, 12)) == (*active, 23), "active fields")
        require(self.u.mem_read(STATUS, 1)[0] & 3 == (3 if any(words) else 0), "status propagation")
        for i in range(2):
            require(unpack("<4i", self.u.mem_read(RAM + 0x3948 + i * 16, 16)) == (words[i],)*4,
                    "four copies")
        require(self.dispatch(request) == pack(">3iB3x", *active, 23, int(any(words))),
                "read back the applied state")
        scaled = [min(2**31 - 1, max(-2**31, n * 199)) for n in active]
        outputs = unpack("<11i", self.u.mem_read(output, 44))
        require(outputs[2:] == (*active, *active, *scaled, 1, 1, 0), "SRIC output mapping")


def temperature_label(e, service):
    """Match selector 2 to the RTOS display label, stopping at the string copy."""
    frame = e.alloc(128) + 64
    e.w32(frame - 0x3C, 2)
    observed = []

    def start(em):
        em.u.reg_write(em._reg.UC_ARM_REG_R11, frame)
        em.u.reg_write(em._reg.UC_ARM_REG_R6, service)

    def stop(em):
        observed.append(em.reg("r1"))
        em.u.reg_write(em._reg.UC_ARM_REG_PC, fw.STOP)

    e.watch[0x5259C0E0] = start
    e.watch[0x526AC8C0] = stop
    e.call(0x5259C0E0, limit=100)
    del e.watch[0x5259C0E0], e.watch[0x526AC8C0]
    require(observed == [0x53C5B414] and e.read(observed[0], 5) == b"M100\0" and
            e.r32(0x5259C110) == 0x5259C230, "temperature display label")
    return e.read(observed[0], 4).decode("ascii")


def verify(decoded: bytes) -> dict:
    require(sha256(decoded).hexdigest() == DECODED, "expected K-3 III 2.20 decoded.bin")
    image = decoded[SRIC:SRIC + 122880]
    require(u32(image, 0x181CC) == 0x1E and u32(image, 0x181D0) == 0xCA27 and
            u32(image, 0x181F4) == 0x42 and u32(image, 0x181F8) == 0xCB7F, "SRIC table")
    m = Sric(image)
    e = fw.Emulator(decoded[fw.RTOS_OFFSET:fw.RTOS_OFFSET + fw.RTOS_SIZE])
    for vptr, typ in TYPES.items():
        name = f"N15SricCommCommand{len(typ)}{typ}E".encode() + b"\0"
        require(e.read(e.r32(e.r32(vptr - 4) + 4), len(name)) == name, "RTTI")
    service, obj, comm, state = (e.alloc(256) for _ in range(4))
    e.w32(service + 0x64, comm)
    e.w32(service + 0x18, obj)
    e.w32(obj + 0xC, comm)
    e.w32(obj + 0x10, state)
    e.w8(comm + 0x8E, 1)
    e.w8(comm + 0x8D, 0xFF)
    cache, node, reply, payload = (e.alloc(256) for _ in range(4))
    e.w32(comm + 0x74, cache)
    e.w32(cache + 0x34, cache)
    e.w32(node + 8, reply)
    e.w8(reply + 4, 0x42)
    e.w32(reply + 8, 16)
    e.w32(reply + 16, payload)
    queue, saved, seen = [], [], []

    def capture(em):
        p = em.reg("r1")
        require(em.r32(p + 8) == 16, "queued length")
        queue.append((em.r8(p + 4), em.read(em.r32(p + 16), 16)))
        return 1

    def lookup(em):
        require(em.r8(em.reg("r1")) == 0x42, "reply lookup")
        return node

    def save(em):
        require(em.reg("r1") == 2 and em.reg("r2") == 16 and em.reg("r3") == state, "save args")
        saved.append(em.read(state, 16))
        return 1

    def restore(em):
        require(em.reg("r1") == 2 and em.reg("r2") == state, "restore args")
        em.u.mem_write(state, saved[0])
        return 1

    def scalar(em):
        require([em.reg("r0"), em.reg("r1"), em.reg("r2")] == [service, 2, 0], "scalar args")
        em.u.reg_write(em._reg.UC_ARM_REG_S0, unpack("<I", pack("<f", reference))[0])
        return 0

    def length_of_slot(em):
        require(em.reg("r1") == 2, "slot key")
        return length

    def record_type(em):
        seen.append(em.r32(em.reg("r1")))

    # Let the real factory initialize and verify its type before substituting
    # a deterministic source for the floating-point reading.
    e.stubs.update({fw.GUARD_ACQUIRE: 1, fw.GUARD_RELEASE: 0, fw.ATEXIT: 0})
    factory = e.call(0x531592FC, limit=1000)
    name = b"18TemperatureFactory\0"
    require(e.read(e.r32(e.r32(e.r32(factory) - 4) + 4), len(name)) == name, "temperature RTTI")
    e.w8(factory - 4, 1)
    e.w32(factory + 4, service)
    e.watch.update({0x52F31C64: record_type, 0x52F304A4: record_type})
    e.stubs.update({0x52F32524: 0, 0x530ED0F4: 0, 0x530ED2CC: 0, 0x52F32140: 0,
                    0x530F1A68: 0, 0x530F1BBC: 0, 0x530EF074: capture, 0x52F33810: lookup,
                    0x53304FA8: length_of_slot, 0x53305104: restore, 0x533084FC: service,
                    0x53158F84: scalar,
                    0x533052B8: save, 0x52F2FAEC: service})
    require(e.call(0x52DDD48C, service, limit=10000) == 1, "RTOS request")
    require(queue == [(0x42, bytes(16))] and seen == [0x538D48E0, 0x538D4A40], "request pair")
    request = queue.pop()
    bound = (2**31 - 1) // 199
    tests = [(0x1020304, -1234567, 0x43212345), (5, 0, 0), (0, -5, 0), (0, 0, -1), (0, 0, 0),
             (bound, -bound, 7), (bound + 1, -bound - 1, 8), (-2**31, 2**31 - 1, 9)]
    for index, words in enumerate(tests):
        reference = baseline = 30.75 if index % 2 == 0 else -30.75
        saved.clear()
        for flag in (0xFE, 0xFF):
            m.u.mem_write(ACTIVE, pack("<3i", *words))
            m.u.mem_write(STATUS, bytes([flag]))
            data = m.dispatch(request)
            require(m.trace == [0xCB7E, 0xCAF8] and data == pack(">3iB3x", *words, flag & 1),
                    "0x42 SRIC encode")
            e.u.mem_write(payload, data)
            e.u.mem_write(state, b"\xa5" * 16)
            seen.clear()
            e.call(0x52F36450, obj, limit=10000)
            require(seen == [0x538D4A40], "response type")
            if flag & 1:
                require(saved == [pack("<3ih", *words, int(baseline)) + b"\xa5\xa5"], "RTOS decode")
            else:
                require(not saved and e.read(state, 16) == b"\xa5" * 16, "status zero")
        # Replay the separate read path with a simulated 16-byte slot.
        # Invalid length or reference mismatch zeroes the three fields only.
        limits = []
        if index == 0:
            limits.extend([(16, -6, False), (16, -5, True), (16, 5, True),
                           (16, 6, False), (15, 0, False), (17, 0, False)])
        limits.append((16, 0, True))
        for length, delta, keep in limits:
            reference = baseline + delta
            e.u.mem_write(state, b"\xa5" * 16)
            seen.clear()
            e.call(0x52F30D18, limit=10000)
            expected = pack(">3i4x", *words) if keep else bytes(16)
            require(seen == [0x538FAAF0] and queue == [(0x1E, expected)], "RTOS reuse")
            message = queue.pop()
        m.u.mem_write(ACTIVE, pack("<3i", 17, 19, 23))
        m.u.mem_write(STATUS, bytes([0 if any(words) else 3]))
        m.u.mem_write(RAM + 0xE97, b"\0")
        require(m.dispatch(message) == bytes(16) and m.trace == [0xCA26], "0x1e SRIC ack")
        require(unpack("<3i", m.u.mem_read(STAGED, 12)) == words and
                m.u.mem_read(RAM + 0xE97, 1)[0] == 1, "SRIC received")
        m.apply(words, request)
    label = temperature_label(e, service)
    require(not e.asserts and not e.bad_access, "RTOS exception")
    return {
        "decoded_sha256": DECODED,
        "rtos_va": {"query": "0x52ddd48c", "save": "0x52f36450", "restore": "0x52f363a4",
                    "send": "0x52f365b8", "type_by_vptr": {hex(k): v for k, v in TYPES.items()}},
        "sric_relative": {"dispatch": "0xbb20", "reply_0x42": "0xcaf8", "receive_0x1e": "0xca26",
                          "apply": "0x12986", "scale": "0x12860"},
        "payload_0x42": "16 bytes: BE32 x3, status bit 0 in byte 12, three zero bytes",
        "save": "Nonzero status: three words and truncated TemperatureFactory input 2 at +12 "
                "in a 16-byte slot (key 2). Bytes 14 and 15 untouched.",
        "temperature": {"selector": 2, "label": label, "label_va": "0x53c5b414",
                        "value_call_va": "0x5259c0ec", "branch_slot_va": "0x5259c110"},
        "reuse": {"lengths_tested": [15, 16, 17], "required_length": 16,
                  "deltas_tested": [-6, -5, 0, 5, 6], "accepted_inclusive": [-5, 5],
                  "fallback": "three zero words"},
        "payload_0x1e": "16 bytes: BE32 x3, four zero bytes. SRIC stages all three.",
        "apply": "With the update pending and latch clear, any nonzero word enables copying "
                 "words 0 and 1. Word 2 of the active set stays unchanged. Two outputs use "
                 "signed 32-bit saturation of the active values multiplied by 199.",
        "triples": len(tests), "scale_boundary": bound, "readback_verified": True,
        "limits": "Separate calls with synthetic RAM. Queue, reply cache lookup, transport, "
                  "persistence, temperature source and peripheral destinations are simulated. "
                  "No validation of physical axes, sensor placement, units, timing, wire frames or stabilization.",
    }

"""Trace K-3 III DeepLearningPipeService and bitmap preparation up to DSP transport.

The file service supplies a deterministic synthetic bitmap in memory. The
pipeline case skips acquisition, image preparation, scheduling and output.
No device traffic is sent and no DSP computation or inference is simulated.
"""
from hashlib import sha256
from struct import pack_into, unpack

import k3iii_tuning_emulator as fw

PIPE_CALLBACK = 0x5302C2B4
PIPE_RUN = 0x5302D0F0
BITMAP_RUN = 0x5259D0A4
PACKAGE = 0x5302C8F4
TRANSPORT = 0x5319B7B4
TABLE_A, TABLE_B = 0x539D7D08, 0x53932548
DSP_OFFSET = 0x186996C


def require(ok, message):
    if not ok:
        raise ValueError(message)


def bitmap(width, height, bits):
    header = bytearray(54)
    pixels = bytes((11*x + 23*y + 71*c + x*y) % 256
                   for y in range(56) for x in range(56) for c in range(3))
    pack_into("<2sI4xIIiiHH", header, 0, b"BM", 54 + len(pixels), 54, 40,
              width, height, 1, bits)
    return bytes(header) + pixels


def layout(pixels):
    out = bytearray()
    for channel in (2, 1, 0):
        for y in reversed(range(56)):
            out.extend(bytes(4))
            out.extend(pixels[y * 168 + channel:(y+1) * 168:3])
            out.extend(bytes(4))
    return bytes(out)


def replay(rtos, shape):
    em = fw.Emulator(rtos)
    obj, svc, dsp, fs, methods, argv, config, pipe = [em.alloc(0x200) for _ in range(8)]
    area = (em.alloc(0xc0080) + 63) & ~63
    em.w32(obj + 0x28, dsp)
    em.w32(obj + 0x2c, area)
    em.w32(svc + 8, obj)
    em.w32(svc + 0x14, fs)
    em.w32(fs, methods)
    em.w32(argv + 4, argv + 32)
    em.u.mem_write(argv + 32, b"sample.bmp\0")
    source = bitmap(*shape) if shape else b""
    expected = layout(source[54:]) if shape else b""
    cursor = 0
    calls, submitted = [], []

    def open_file(e):
        e.w32(e.reg("r3"), 1)
        return 0

    def read_file(e):
        nonlocal cursor
        n = e.reg("r3")
        data = source[cursor:cursor+n]
        require(len(data) == n and n in (54, 9408), "bitmap read")
        e.u.mem_write(e.reg("r2"), data)
        cursor += n
        return 0

    def seek(e):
        nonlocal cursor
        cursor = e.reg("r2")
        require(cursor == 54, "bitmap pixel offset")
        return 0

    for offset, method in ((0x20, open_file), (0x24, 0), (0x28, read_file), (0x30, seek)):
        em.w32(methods + offset, fw.STOP + offset)
        em.stubs[fw.STOP + offset] = method

    def stop(e):
        e.u.reg_write(e._reg.UC_ARM_REG_PC, fw.STOP)

    def submit(e):
        msg = e.r32(e.reg("sp"))
        words = unpack("<10I", e.read(msg, 40))
        require(words[0] == 0x53932270 and bool(words[-1]) == bool(shape), "DSP message")
        require(e.reg("r0") == dsp and e.reg("r2") == 4, "service or request type")
        require(words[2:5] == (area, TABLE_A, TABLE_B), "work or table pointers")
        require(words[5:8] == (0x80808, 0xc0c0c0a, 0xc0c0c0c), "message fields")
        if shape:
            actual = e.read(area, len(expected))
            require(actual == expected, "planar color order, padding or row order")
        submitted.append(hex(e.reg("lr") - 4))
        stop(e)

    def enter(e):
        calls.append(hex(e.reg("lr") - 4))

    em.stubs.update({0x52F50F6C: svc, 0x5302C114: svc, 0x5319D460: 0,
                     0x53100D84: 0, 0x53100E00: 0, 0x5319C35C: 0,
                     0x5302C714: 0, 0x5302D01C: 0, 0x5302D0C4: 0,
                     0x530DD678: 0, fw.POOL_ALLOC: lambda e: e.alloc(e.reg("r1")),
                     0x53100D90: 0})
    rejected = []

    def reject(e):
        rejected.append(True)
        stop(e)

    em.watch[0x5259D408] = reject
    em.watch[PACKAGE] = enter
    em.watch[TRANSPORT] = submit
    if shape:
        em.call(BITMAP_RUN, 2, argv, limit=2000000)
        valid = shape == (56, 56, 24)
        require(cursor == (9462 if valid else 54) and len(rejected) == (not valid), "BMP gate")
        require(calls == (["0x5259d338"] if valid else []) and
                submitted == (["0x5302ca54"] if valid else []), "bitmap requests")
        result = {"width_height_bits": list(shape), "read_bytes": cursor,
                  "checked_planar_bytes": len(expected) if valid else 0}
    else:
        result = route(em, pipe, obj, config, stop)
        require(calls == ["0x5302d148"] * 2 and submitted == ["0x5302c9d8"] * 2, "pipe request")
    require(not em.asserts and not em.bad_access, "unexpected ARM status")
    return dict(result, package_calls=calls, transport_calls=submitted)


def route(em, pipe, obj, config, stop):
    """Capture the AE service's event, then explicitly deliver it via the pipe's virtual method."""
    ae = em.alloc(0x7000)
    em.w32(0x547B0F84, 1)  # constructed singleton
    em.w32(0x547B0F88 + 4, pipe)
    em.w32(0x547B0F88 + 8, obj)
    em.stubs.pop(0x5302C114)
    require(em.call(0x5302C27C, pipe, limit=500) == 1 and em.r32(pipe + 0x30) == obj,
            "pipe service binding")
    em.w32(pipe + 4, 0x53932198)  # secondary vtable from the firmware's pipe type
    ti = em.r32(em.r32(pipe + 4) - 4)
    require(em.read(em.r32(ti + 4), 26) == b"23DeepLearningPipeService\0", "RTTI")
    entry = em.r32(em.r32(pipe + 4) + 12)
    require(entry == 0x5302C318, "event callback")

    def setup(e):
        e.u.reg_write(e._reg.UC_ARM_REG_R4, ae)
        e.u.reg_write(e._reg.UC_ARM_REG_R5, 0)

    def check_binding(e):
        require(e.reg("r0") == 1 and e.reg("r1") == 0x538B321C and e.reg("r2") == 0x538B30B0,
                "AE member check")
        require(e.read(e.reg("r1"), 19) == b"m_DeepLearningPipe\0", "member name")
        path = e.read(e.reg("r2"), 96).split(b"\0")[0]
        require(path.endswith(b"/AeSensorService.cpp"), "AE source label")
        stop(e)

    em.watch[0x52D8A428] = setup
    em.watch[0x52D8A454] = check_binding
    em.call(0x52D8A428, limit=500)
    require(em.r32(ae + 0x49C) == pipe, "AE pipe reference")
    em.w32(ae + 0x4A0, config)
    queued = []

    def capture(e):
        queued.append((e.reg("r0"), e.reg("r1")))
        stop(e)

    em.stubs[0x52D8AC34] = 0  # keep input configuration synthetic
    em.watch[0x530EF074] = capture
    em.watch[0x52D8AE94] = stop
    for enabled in (0, 1):
        em.w32(0x545FCCCC, enabled)
        em.call(0x52D8AD30, ae, 0, limit=600)
        require(len(queued) == enabled, "AE event branch")
    recipient, event = queued[0]
    require(recipient == pipe + 4 and em.r32(event + 8) == config and em.r32(event + 12) == 1,
            "event destination or contents")
    em.watch[PIPE_CALLBACK] = lambda e: require(e.reg("r0") == pipe, "pipe adjustment")
    em.watch[PIPE_RUN] = lambda e: require((e.reg("r0"), e.reg("r1")) == (obj, config),
                                         "configuration handoff")
    em.call(entry, recipient, event, limit=200000)
    # A separate Live View context owns its own configuration. Run the
    # original stores, recipient setup and slot-15 dispatch as bounded slices.
    host, view, live = em.alloc(0xa000), em.alloc(0xc000), em.alloc(0x200)
    em.w32(host + 0x454, view)
    em.w32(host + 0x414, em.alloc(0x200))

    def set_view(e):
        e.u.reg_write(e._reg.UC_ARM_REG_R4, view)

    def set_host(e):
        e.u.reg_write(e._reg.UC_ARM_REG_R8, host)

    def dispatch(e):
        e.u.reg_write(e._reg.UC_ARM_REG_R4, host)
        e.u.reg_write(e._reg.UC_ARM_REG_R5, live)

    def live_binding(e):
        require(e.reg("r0") == 1 and e.read(e.reg("r1"), 21) == b"m_DeepLearningConfig\0" and
                e.read(e.reg("r2"), 31) == b"src/LiveViewProcessAeAfAwb.cpp\0", "LV labels")
        stop(e)

    em.watch[0x52D337B0] = set_view
    em.watch[0x52D337D4] = live_binding
    em.watch[0x52D21580] = set_host
    em.watch[0x52D215A0] = stop
    em.watch[0x52D265EC] = dispatch
    em.call(0x52D337B0, live, limit=100)
    em.call(0x52D21580, limit=200)
    require(em.r32(view + 0x5618) == live and em.r32(host + 0x3A8) == pipe + 4 and
            em.r32(host + 0x360) == 1, "LV config and recipient")
    em.call(0x52D265EC, limit=200)
    require(len(queued) == 2, "expected live event")
    recipient, event = queued[1]
    require(recipient == pipe + 4 and event == host + 0x1BC + 15*20 and
            em.r32(event + 8) == live and em.r32(event + 12) == 1, "LV slot 15")
    config = live
    em.call(entry, recipient, event, limit=200000)
    return {"live_config_store": "0x52d337bc", "live_queue": "0x52d25c44", "live_slot": 15,
            "live_config_offset": "0x5618", "live_event_kind": 1,
            "ae_binding": "0x52d8a428", "member_offset": "0x49c", "queue_call": "0x52d8ade4",
            "bit_zero_clear_events": 0, "bit_zero_set_events": 1, "event_kind": 1,
            "virtual_method": hex(entry), "pipe_callback": hex(PIPE_CALLBACK),
            "service_run": hex(PIPE_RUN)}


def verify(decoded):
    rtos = decoded[fw.RTOS_OFFSET:fw.RTOS_OFFSET+fw.RTOS_SIZE]
    require(sha256(rtos).hexdigest() == fw.RTOS_SHA256, "expected K-3 III 2.20 RTOS")
    start = TABLE_A - fw.BASE
    dsp = DSP_OFFSET + 0x2C6C70
    require(rtos[start:start+160320] == decoded[dsp:dsp+160320], "shared table")
    shapes = ((56, 56, 24), (55, 56, 24), (56, 55, 24), (56, 56, 8))
    return {"pipe": replay(rtos, None), "bitmap": [replay(rtos, s) for s in shapes],
            "bitmap_entry": hex(BITMAP_RUN), "plane_order": "RGB", "row_stride": 64,
            "row_padding_each_side": 4, "request_builder": hex(PACKAGE),
            "transport_boundary": hex(TRANSPORT), "request_type": 4,
            "rtos_tables": [hex(TABLE_A), hex(TABLE_B)], "table_a_shared_bytes": 160320,
            "scope": "The AE and Live View event producers, manually delivered callback and request "
                     "builder run in separate ARM calls with synthetic state. The pipe object, "
                     "vtable selection, flags and configuration are supplied. Live View and AE input formation, "
                     "scheduling, hardware and DSP execution are not replayed. RGB layout verified "
                     "only on a synthetic 24-bit BMP in the diagnostic path."}

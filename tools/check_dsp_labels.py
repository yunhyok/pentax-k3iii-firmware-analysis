"""Check how the K-3 III 2.20 diagnostic view labels two padded output maps.

The pipe callback and LiveViewProcess completion handler run on ARM. A model
supplies distinguishable maps in the two output slots checked separately by
check_dsp_scores. Message delivery between subsystems is synchronous here.
The labels apply to the map buffers, not to the separate six scalar scores.
"""
from hashlib import sha256
from struct import pack, unpack_from

PIPE = 0x5302C2B4
RUN = 0x5302D0F0
COMPLETE = 0x52D2E6EC
SEND = 0x52D21644
DISPATCH = 0x529EB98C
EVENT = 0x528BF7D8
VIEW = 0x52C0C0C0
MAP_SIZE = 64 * 56


def require(ok, label):
    if not ok:
        raise ValueError(label)


def verify(decoded: bytes, *, patterns=None) -> dict:
    import k3iii_tuning_emulator as fw

    image = decoded[fw.RTOS_OFFSET:fw.RTOS_OFFSET + fw.RTOS_SIZE]
    require(sha256(image).hexdigest() == fw.RTOS_SHA256, "expected K-3 III 2.20 RTOS")
    e = fw.Emulator(image)

    def cstring(p):
        return e.read(p, 64).split(b"\0")[0].decode("ascii")

    def check_class(vtable, name):
        raw = cstring(e.r32(e.r32(vtable - 4) + 4))
        require(raw == str(len(name)) + name, "RTTI " + name)

    check_class(0x53932178, "DeepLearningPipeService")
    check_class(0x538A4C74, "LiveViewProcess")
    check_class(0x5368E118, "DeepLearningObjectDetectCheckController")
    check_class(0x53872710, "ObjectDetectCheckView")
    require(e.r32(0x5393218C) == PIPE and e.r32(0x538A4C74 + 8) == 0x52D2F018
            and e.r32(0x5368E140) == EVENT, "callback table entries")

    process, state, config = e.alloc(0xA000), e.alloc(0x5700), e.alloc(0x2600)
    pipe, service, job, result = [e.alloc(0x100) for _ in range(4)]
    # The live view callback is a secondary base at +0x28. The original thunk
    # subtracts 0x28 before forwarding completion 0x04310001 to the process.
    for addr, value in ((process + 0x28, 0x538A4C74), (process + 0x454, state),
                        (process + 0x448, config), (process + 0x460, e.alloc(64)),
                        (state + 0x5618, result), (pipe + 0x30, service),
                        (job + 4, process + 0x28), (job + 8, result), (job + 12, 1)):
        e.w32(addr, value)
    maps = [e.alloc(MAP_SIZE) for _ in range(2)]
    if patterns is None:
        patterns = [bytes((x + 3*y + k) % 101 if x < 56 else 0
                          for y in range(56) for x in range(64)) for k in (5, 47)]
    require(len(patterns) == 2 and patterns[0] != patterns[1] and
            all(len(p) == MAP_SIZE for p in patterns), "expected two distinct padded maps")
    for dst, data in zip(maps, patterns):
        e.u.mem_write(dst, data)
    views = [e.alloc(0x200) for _ in range(2)]
    controller, bus, ring = e.alloc(0x2000), e.alloc(0x100), e.alloc(0x100)
    e.w32(controller, 0x5368E118)
    for i, view in enumerate(views):
        e.w32(controller + 0x18C + 4*i, view)
        e.w32(view, 0x53872710)
        e.w32(view + 0x188, e.alloc(64))
    e.w32(bus + 0x18, ring)
    e.w32(bus + 0x1C, 8 << 16)  # empty, eight slots
    e.w32(bus + 0x24, 7)
    produced, completed, transfers, displays = [], [], [], []

    def fill(em):
        require((em.reg("r0"), em.reg("r1")) == (service, result), "pipe job")
        for i, src in enumerate(maps):
            em.w32(result + 0x88 + 4*i, src)
        produced.append(True)
        return 0

    def complete(em):
        require((em.reg("r0"), em.reg("r1")) == (process, 0x04310001), "completion")
        completed.append(True)

    def send(em):
        key, a, b = unpack_from("<3I", em.read(em.reg("r1"), 12))
        require(key == 0x2B040204 and a != b, "live view message")
        require([em.read(ptr, MAP_SIZE) for ptr in (a, b)] == patterns, "live view copies")
        # Preserve the message before the producing stack frame returns.
        copy = em.alloc(0x20)
        em.u.mem_write(copy, em.read(em.reg("r1"), 0x1C))
        transfers.append(copy)
        return 0

    def observe_view(em):
        i = views.index(em.reg("r0"))
        label = cstring(em.reg("r1"))
        require(label == ("Person", "Bird")[i], "view text")
        require((em.reg("r3"), em.r32(em.reg("sp"))) == (64, 56), "view dimensions")
        require(em.read(em.reg("r2"), MAP_SIZE) == patterns[i], "view input")
        raw = em.read(em.reg("r2"), MAP_SIZE)
        packed = b"".join(raw[j:j+56] for j in range(0, MAP_SIZE, 64))
        displays.append({"packed_sha256": sha256(packed).hexdigest(), "output_offset": hex(0x88 + i*4), "frame_offset": hex(1 + i*0xE01),
                         "label": label, "view_call": hex(em.reg("lr") - 4)})

    # Stub allocation, cache, synchronization, service lookup and UI geometry.
    # Leave the copies, payload assembly, event enqueue and view buffer update intact.
    e.stubs.update({RUN: fill, 0x5330AF74: send, 0x5330AF94: lambda em: em.alloc(em.reg("r1")),
                    0x53100D84: 0, 0x53100D90: 0, 0x530ED03C: 0,
                    0x528C4FCC: bus, 0x528C51A0: bus, 0x528E8DD4: 0,
                    0x530F1A68: 0, 0x530F1BBC: 0, 0x52C02114: 0,
                    0x530F2668: lambda em: em.alloc(em.reg("r0")),
                    0x52BE92B4: 0, 0x52C0205C: 0})
    for method in (0x52C01CBC, 0x530FA0F8, 0x530FA05C, 0x530FA788, 0x530FA234,
                   0x530FA798, 0x530FA244, 0x530FA174, 0x530FA17C, 0x530FA774, 0x52C002E4):
        e.stubs[method] = 0
    e.watch[COMPLETE] = complete
    e.watch[VIEW] = observe_view

    for gate in (0, 1):
        e.w8(config + 0x255D, gate)
        e.call(PIPE, pipe, job, limit=30000)
        require(len(produced) == len(completed) == gate + 1 and len(transfers) == gate,
                "diagnostic gate")
    # Deliver the captured message to the matching dispatcher and use its
    # original ring-buffer entry as input to the controller.
    e.call(DISPATCH, controller, transfers[0], limit=50000)
    require(e.r32(bus + 0x1C) == (8 << 16) + 1 and e.r32(ring) == 0x1C1, "event enqueue")
    payload = e.r32(ring + 4)
    require(e.read(payload, 0x1C02) == b"\1" + patterns[0] + b"\1" + patterns[1], "event maps")
    e.call(EVENT, controller, ring, limit=50000)
    require(len(displays) == 1 and displays[0]["label"] == "Person", "first view")
    toggle = e.alloc(12)
    e.u.mem_write(toggle, pack("<H", 0xDB))
    e.call(EVENT, controller, toggle, limit=50000)
    require(len(displays) == 2 and displays[1]["label"] == "Bird", "second view")
    for view, pattern in zip(views, patterns):
        require(e.read(e.r32(view + 0x180), MAP_SIZE) == pattern, "view-buffer copy")
        require(e.read(view + 0x184, 4) == pack("<HH", 64, 56), "stored dimensions")
    require(not e.asserts and not e.bad_access, "diagnostic replay")
    return {"pipe_callback": hex(PIPE), "completion": "0x04310001", "live_view": hex(COMPLETE),
            "gate_offset": "0x255d", "gate_off_messages": 0, "gate_on_messages": 1,
            "sender": hex(SEND), "message": "0x2b040204", "dispatcher": hex(DISPATCH),
            "event": "0x1c1", "payload_bytes": 0x1C02, "controller": hex(EVENT),
            "view": hex(VIEW), "width_with_padding": 64, "rows": 56, "maps": displays,
            "scope": "Original ARM completion, map copies, event assembly and diagnostic view selection. "
                     "Synthetic maps and objects, modeled message delivery, services and UI geometry. "
                     "No physical display, recognition performance, six-score labels or AF effects tested."}

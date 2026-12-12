"""Replay the K-3 III ARM postprocessor, decision, and four CommonProperty updates.

The message queue is replaced by a synchronous handoff in captured order.
Synthetic features, planes, lens metadata and service objects are used.
No camera I/O, proprietary data export or DSP inference.
"""
from hashlib import sha256
from struct import pack

DISPATCH = 0x52EDE598
INDEX = 0x545241CC
SWAP = 0x52EDFA40
STRIDE = 0x2768
FIELDS = {
    0x62: (0x52ECC0B0, 0x500, 1),
    0x63: (0x52ECC0EC, 0x504, 24),
    0x64: (0x52ECC124, 0x51C, 3136),
    0x65: (0x52ECC15C, 0x115C, 3136),
}


def require(ok, label):
    if not ok:
        raise ValueError(label)


def verify(decoded: bytes, *, capture=None) -> dict:
    import check_dsp_scores as scores
    import k3iii_tuning_emulator as fw

    rtos = decoded[fw.RTOS_OFFSET:fw.RTOS_OFFSET + fw.RTOS_SIZE]
    require(sha256(rtos).hexdigest() == fw.RTOS_SHA256, "expected K-3 III 2.20 RTOS")
    e = fw.Emulator(rtos)
    e.call(scores.INIT_BIAS, limit=1000)
    weights, bias = scores._load_weights(e)
    factory, service, state = (e.alloc(n) for n in (16, 0x800, 0x80))
    buf_a, buf_b = e.alloc(STRIDE*2), e.alloc(STRIDE*2)
    judge = e.alloc(0x100)
    e.w32(factory, service)
    e.w32(service+0x518, state)
    e.w32(state, buf_a)
    e.w32(state+4, buf_b)
    e.call(0x5312C034, judge, limit=80)
    e.stubs.update({0x52EAACF4: factory, 0x530F1A68: 0, 0x530F1BBC: 0})
    sent, selected, swaps, decisions = {}, [], [], []
    fields = []
    for key, (handler, offset, size) in FIELDS.items():
        require(e.r32(INDEX+key*8) == handler and e.r32(INDEX+key*8+4) == 0,
                "CommonProperty dispatch table")
        fields.append({"key": hex(key), "handler": hex(handler), "offset": hex(offset),
                       "mirror_offset": hex(offset+STRIDE), "bytes": size})
        e.watch[handler] = lambda em: selected.append(em.reg("pc"))

    def configure(em):
        # Supply a lens metadata snapshot to the actual AutoPictureService.
        # The separate decision test exercises the original snapshot reader.
        obj, output = em.reg("r0"), em.reg("r1")
        em.w32(obj + 0x24, judge)
        ctx = em.r32(obj + 0x20)
        em.w8(ctx + 0x18 + 0x1F, 10)
        em.w8(ctx + 0x18 + 0x32, 112)
        em.u.mem_write(output + 0x90, pack("<5i", -1, 0, 0, 0, 338))

    def observe(em):
        key = em.reg("r2")
        require(em.reg("r0") == service and key in FIELDS and key not in sent, "queue target")
        sent[key] = em.read(em.reg("r3"), FIELDS[key][2])

    e.watch[scores.FORWARD] = configure
    e.watch[0x5302C654] = lambda em: decisions.append(em.reg("r0"))
    e.watch[scores.QUEUE] = observe
    e.watch[SWAP] = lambda em: swaps.append(em.reg("r1"))
    expected = bytearray(2 * STRIDE)
    results = []
    for orient in (1, 6):
        sent.clear()
        case = scores._exercise(e, weights, bias, orient, None)
        require(list(sent) == [0x64, 0x65, 0x62, 0x63], "capture order")
        require(decisions[-1] == sent[0x62][0], "classification transfer")
        for key, data in sent.items():
            handler, pos, size = FIELDS[key]
            src = e.alloc(size)
            e.u.mem_write(src, data)
            old, new = e.r32(state), e.r32(state+4)
            # Queue ownership and releasing payloads are modeled by the harness.
            e.call(DISPATCH, service, key, src, 0, limit=150000)
            require(selected[-1] == handler and swaps[-1] == 1, "setter dispatch")
            require(e.r32(state) == new and e.r32(state+4) == old, "buffer exchange")
            for off in (pos, pos+STRIDE):
                expected[off:off+size] = data
            for ptr in (old, new):
                require(e.read(ptr, 2*STRIDE) == expected, "two snapshots after update")
        active = e.r32(state)
        maps = tuple(e.read(active+FIELDS[key][1], 3136) for key in (0x64, 0x65))
        if capture is not None and orient == 1:
            capture.extend(maps)
        hashes = {hex(k): sha256(e.read(active+pos, n)).hexdigest()
                  for k, (_, pos, n) in FIELDS.items() if k != 0x62}
        require(hashes == case["message_sha256"], "postprocessing-to-property match")
        results.append({"orientation": orient, "decision_byte": e.r8(active+0x500),
                        "active_sha256": hashes, "buffer_pair_matches": 4})
    require(len(selected) == len(swaps) == 8 and len(decisions) == 2, "call counts")
    require(not e.asserts and not e.bad_access, "emulator status")
    return {"dispatch": hex(DISPATCH), "index": hex(INDEX), "swap": hex(SWAP),
            "buffer_bytes": 2 * STRIDE, "half_bytes": STRIDE, "fields": fields,
            "order": [hex(k) for k in sent], "updates": len(swaps), "cases": results,
            "scope": "Synthetic tensors and metadata. Original ARM math, AutoPictureService and "
                     "property dispatch. Modeled queue, locks, allocations and service lookup. "
                     "Consecutive events, not evidence of atomic publication of all four."}

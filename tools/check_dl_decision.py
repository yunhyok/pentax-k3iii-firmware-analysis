"""K-3 III 2.20 score-to-decision checks using the original ARM forwarder.

Only synthetic scores and synthetic context are used. Initialization of the
metadata singletons is modeled as complete. Lens snapshots are synthetic. Both the decision and the
two message wrappers run, stopping at the queue service. The scene lookup
receives explicit indices in a separate test. No classifier names or linkage
from the queue to a camera setting are assumed.
"""
from collections import Counter
from hashlib import sha256
from itertools import product
from math import nextafter
from struct import pack, unpack_from


FORWARD = 0x5302C5F0
DECIDE = 0x5312C15C
LATE = 0x5312C04C
QUEUE = 0x530EF074
LOOKUP = 0x53141D98
THRESHOLDS = 0x539322A8
T = (0.8, 0.9, 0.7, 0.988, 0.994, 0.95)
ZERO = (0.0,) * 6


def require(condition, label):
    if not condition:
        raise ValueError(label)


def predict(scores, *, a, b, c, d, meta_a, meta_b, adjustment):
    """Finite scores, bounded integers and the tested metadata profiles only."""
    first = 5 * meta_a - 50
    second = (50, 40, 60, 70, 20, 30, 10, 0)[meta_b % 8] + max(-10, 5*(meta_b // 8) - 50)
    if second < 0:
        second = first
    bound = first + 70 if first >= 0 else 60
    delta = ((second + 200) >> 1) - ((10 * adjustment) >> 8)
    if b > 0:
        return 1, "forced"
    if first == second or delta <= 46:
        if scores[0] > T[0] and scores[0] > scores[1]:
            return 5, "pair"
        if scores[1] > T[1] and scores[1] > scores[0]:
            return 7, "pair"
        return 0, "pair"
    if second < bound and (second < bound - 10 or delta <= 64):
        return 0, "gap"
    if c > 270 and a > 6:
        return 8, "late"
    if scores[3] > T[3] and a <= -1:
        return 6, "late"
    if scores[2] > T[2] and scores[2] > scores[4]:
        return 4, "late"
    if scores[4] > T[4] and scores[4] > scores[2] and d > 337:
        return 9, "late"
    return (3 if scores[5] > T[5] else 2), "late"


def verify(decoded: bytes) -> dict:
    import k3iii_tuning_emulator as fw

    rtos = decoded[fw.RTOS_OFFSET:fw.RTOS_OFFSET + fw.RTOS_SIZE]
    require(sha256(rtos).hexdigest() == fw.RTOS_SHA256, "expected K-3 III 2.20 RTOS")
    thresholds = tuple(unpack_from("<d", rtos, THRESHOLDS-fw.BASE+56*i)[0] for i in range(6))
    require(thresholds == T, "score thresholds")
    e = fw.Emulator(rtos)
    obj, ctx, judge, output, factory, service = (e.alloc(0x200) for _ in range(6))
    e.w32(obj + 0x20, ctx)
    e.w32(obj + 0x24, judge)
    e.w32(factory, service)
    # Exercise the AutoPictureService constructor and real lens snapshot
    # functions. Supply initialized lookup objects, replacing only their
    # lock/unlock operations, rather than injecting the decision inputs.
    e.call(0x5312C034, judge, limit=50)
    require(e.r32(judge) == 0x53A768E8, "AutoPictureService constructor")
    for vtable, label in ((0x53A768E8, b"18AutoPictureService"),
                          (0x53C5C3D0, b"26LensDataInformationFactory"),
                          (0x53C5BAE0, b"24LensCommunicationFactory")):
        address = e.r32(e.r32(vtable-4)+4)
        require(e.read(address, len(label)+1) == label+b"\0", "service RTTI")
    info, comm = e.alloc(0x200), e.alloc(0x200)
    for guard in (0x547BB18C, 0x547BC1C0, 0x547BC07C):
        e.w32(guard, 1)
    e.w32(0x547BC1C8, info)
    e.w32(0x547BC084, comm)
    e.stubs.update({0x530F1A68: 0, 0x530F1BBC: 0})
    messages, decisions, paths = {}, [], []
    emitted, raw, path_counts = Counter(), Counter(), Counter()
    digest = sha256()

    def send(em):
        key = em.reg("r2")
        require(key in (0x62, 0x63) and key not in messages and em.reg("r0") == service,
                "queue key, service or order")
        messages[key] = em.read(em.reg("r3"), 1 if key == 0x62 else 24)
        return 0

    def entered(em):
        require((em.reg("r0"), em.reg("r1"), em.reg("r2")) == (judge, ctx, output),
                "decision arguments")
        paths.append(DECIDE)

    e.stubs.update({0x52EAACF4: factory, QUEUE: send})
    e.watch[DECIDE] = entered
    e.watch[LATE] = lambda em: paths.append(LATE)
    e.watch[0x5312C29C] = lambda em: paths.append(0x5312C29C)
    e.watch[0x5302C654] = lambda em: decisions.append(em.reg("r0"))

    def test(scores=ZERO, *, a=-1, b=0, c=0, d=338, meta_a=10, meta_b=112,
             code=0, mask=0):
        # a,b,c,d at +90,94,9c,a0. +98 is copied but unused in this decision.
        # Keep metadata selectors fixed except for these three byte inputs.
        require(code in (0, 64, 73, 82), "outside the tested lookup domain")
        args = (a, b, 0, c, d)
        e.u.mem_write(output+0x28, pack("<6d", *scores))
        e.u.mem_write(output+0x90, pack("<5i", *args))
        e.w8(info+4+0x1F, meta_a)
        e.w8(info+4+0x32, meta_b)
        e.w8(info+4, 3 if code else 0)
        e.w8(info+4+0x38, code)
        flags = (mask & 7) | ((mask & 8) << 8)
        e.u.mem_write(comm+0x30, pack("<H", flags))
        e.call(0x5302D01C, obj, limit=20000)
        require(e.read(ctx+0x18, 176) == e.read(info+4, 176), "lens data copy")
        require(e.read(ctx+0xC8, 8) == pack("<4H", *(flags & x for x in (1, 2, 4, 2048))),
                "lens masks")
        # This profile selects the unscaled 16-bit table path.
        index = int.from_bytes(e.read(0x53A71D00 + code*2, 2), "little") if code else 0
        adj = int.from_bytes(e.read(0x53A5FBF8 + index*2, 2), "little")
        predicted, path = predict(scores, a=a, b=b, c=c, d=d, meta_a=meta_a,
                                  meta_b=meta_b, adjustment=adj)
        messages.clear()
        decisions.clear()
        paths.clear()
        e.call(FORWARD, obj, output, limit=20000)
        require(not e.bad_access and not e.asserts, "ARM status")
        extras = {"pair": [0x5312C29C], "late": [LATE]}.get(path, [])
        require(paths == [DECIDE] + extras and decisions == [predicted], "decision path")
        final = 0 if mask & 7 and mask & 8 else predicted
        require(list(messages) == [0x62, 0x63] and messages[0x62] == bytes([final]) and
                messages[0x63] == pack("<6f", *scores), "ARM decision and float messages")
        raw[predicted] += 1
        emitted[final] += 1
        path_counts[path] += 1
        digest.update(pack("<6d5i4B", *scores, *args, meta_a, meta_b, code, mask))
        digest.update(bytes([predicted, final]) + messages[0x63])
        return final

    def one(i, value):
        return tuple(value if i == j else 0.0 for j in range(6))

    boundaries = []
    for i, t in enumerate(T):
        below, above = nextafter(t, 0.0), nextafter(t, 1.0)
        require(pack("<f", below) == pack("<f", t) == pack("<f", above), "float32 tie")
        result = [test(one(i, x), meta_b=7 if i < 2 else 112) for x in (below, t, above)]
        boundaries.append({"score_index": i, "threshold": t, "below_equal_above": result})
    require([r["below_equal_above"][2] for r in boundaries] == [5, 7, 4, 6, 9, 3],
            "single-score outcomes")
    # All 64 binary vectors under six different contexts.
    for scores in product((0.0, 1.0), repeat=6):
        for kwargs in ({"meta_b": 7}, {"meta_b": 64}, {}, {"a": 0, "d": 337},
                       {"a": 7, "c": 271}, {"b": 1}):
            test(scores, **kwargs)
    for m in range(256):
        test((1., 0., 1., 0., 0., 0.), meta_b=m)
    for ma, mb, code in product((0, 9, 10, 14), (6, 7, 64, 80, 96, 112, 159, 255),
                                (0, 64, 73, 82)):
        test((0., 1., 0., 0., 0., 1.), meta_a=ma, meta_b=mb, code=code)

    checks = {
        "tie_0_1": test((1., 1., 0., 0., 0., 0.), meta_b=7),
        "tie_2_4": test((0., 0., 1., 0., 1., 0.)),
        "score3_with_a_minus1_or_0": [test(one(3, 1.), a=x) for x in (-1, 0)],
        "score4_with_d_337_or_338": [test(one(4, 1.), d=x) for x in (337, 338)],
        "zero_scores_a_6_7_cross_c_270_271":
            [test(a=x, c=y) for x, y in product((6, 7), (270, 271))],
        "zero_scores_b_minus1_0_1": [test(b=x) for x in (-1, 0, 1)],
        "score0_with_meta_b_7_64_112": [test(one(0, 1.), meta_b=x) for x in (7, 64, 112)],
        "mask_0_to_15_for_raw_8": [test(a=7, c=271, mask=x) for x in range(16)],
    }
    require(set(raw) == set(emitted) == set(range(10)), "all decision values")
    rows = [[e.call(LOOKUP, 0, i, variant, limit=200) for i in range(10)] for variant in (0, 1)]
    require(rows[0] == rows[1] == [2, 3, 4, 4, 4, 1, 3, 2, 4, 2], "scene lookup")
    require(not e.bad_access and not e.asserts, "lookup status")

    return {
        "forward": hex(FORWARD), "decision": hex(DECIDE), "late_branch": hex(LATE),
        "queue_stub": hex(QUEUE), "threshold_base": hex(THRESHOLDS), "threshold_stride": 56,
        "score_input": "six f64 from +0x28, zero-based. Key 0x63 sends six rounded f32.",
        "context_fetch": "0x5302d01c", "decision_class": "AutoPictureService",
        "metadata_source": "LensDataInformationFactory, 176 bytes",
        "flags_source": "LensCommunicationFactory, u16 at service +0x30",
        "flag_masks": ["0x1", "0x2", "0x4", "0x800"],
        "context": "a,b,c,d at input +0x90,+0x94,+0x9c,+0xa0. Metadata bytes relative "
                   "to context +0x18: meta_a +0x1f, meta_b +0x32, code +0x38.",
        "margin_tests": "Adjacent f64 on either side and equality. Each triplet rounds "
                        "to one f32 value for key 0x63.",
        "boundaries": boundaries, "controls": checks,
        "mask": "Bits 0 to 3 represent nonzero u16 fields at context +0xc8,+0xca,+0xcc,+0xce. "
                "If bit 3 and any lower bit are set, key 0x62 is zero.",
        "cases": sum(raw.values()), "raw_counts": [raw[i] for i in range(10)],
        "key_0x62_counts": [emitted[i] for i in range(10)],
        "paths": dict(path_counts), "cases_sha256": digest.hexdigest(),
        "independent_lookup": {"address": hex(LOOKUP), "indices": list(range(10)),
                               "custom_image_ids_two_variants": rows},
        "scope": "Original ARM decision and messages under synthetic scores and metadata. "
                 "No claim about scene labels, lens field units, live frequency or direct "
                 "delivery of key 0x62 to the independently tested scene lookup.",
    }

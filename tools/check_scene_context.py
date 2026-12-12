"""K-3 III 2.20 lens metadata producer, two readers and AutoPicture decision.

The service fields are synthetic, including the two communication blocks.
The ARM producer constrains the metadata for every decision in this check.
No image, physical lens or live flag transitions are simulated.
"""
from collections import Counter
from hashlib import sha256
from math import log2
from struct import pack, unpack, unpack_from


def require(ok, what):
    if not ok:
        raise ValueError(what)


def nominal(code):
    if code < 64:
        return 0
    q, h = divmod(code - 64, 4)
    return ((16 + q) * 10 * 4**h + 8) // 16


def verify(decoded: bytes) -> dict:
    import k3iii_tuning_emulator as fw

    rtos = decoded[fw.RTOS_OFFSET:fw.RTOS_OFFSET + fw.RTOS_SIZE]
    require(sha256(rtos).hexdigest() == fw.RTOS_SHA256, "K-3 III 2.20 RTOS")
    lut = unpack_from("<256H", rtos, 0x53A5FBF8 - fw.BASE)
    require(all(v == int(256 * log2(max(i, 1))) for i, v in enumerate(lut)), "log table")
    e = fw.Emulator(rtos)
    info, comm, src, aux, packet, raw, ctx, obj, out, judge, factory = (
        e.alloc(0x200) for _ in range(11))
    for guard in (0x547BC1C0, 0x547BB18C, 0x547BC07C):
        e.w32(guard, 1)
    e.w32(0x547BC1C8, info)
    e.w32(0x547BC1CC, aux)
    e.w32(0x547BC084, comm)
    e.stubs.update({0x530F1A68: 0, 0x530F1BBC: 0})
    for offset in range(8, 32, 4):
        e.w32(0x547BC080 + offset, src if offset == 24 else aux)
    e.u.mem_write(comm, b"\xff" * 0xC0)
    e.call(0x53161FEC, comm, limit=2000)
    name = e.r32(e.r32(e.r32(comm) - 4) + 4)
    require(e.read(name, 20) == b"17LromCommunication\0", "communication class")
    require(e.read(comm+0x30, 2) == b"\0\0", "constructor flags")
    e.u.mem_write(comm+0x3E, b"\xff" * 128)
    e.call(0x53161E50, comm, limit=2000)
    require(e.read(comm+0x30, 2) == b"\1\0" and e.read(comm+0x3E, 128) == bytes(128),
            "communication initialization")
    e.w32(src+4, comm)
    e.w32(src+8, aux)
    e.w32(src+12, e.alloc(0x5300))
    e.w32(src+0x28, info)
    e.w32(obj+0x20, ctx)
    e.w32(obj+0x24, judge)
    e.call(0x5312C034, judge, limit=50)
    scores = [1, 0, 1, 0, 0, 0]
    e.u.mem_write(out+0x28, pack("<6d", *scores))
    e.u.mem_write(out+0x90, bytes(20))
    seen, messages = [], []
    e.w32(factory, aux)
    e.stubs[0x52EAACF4] = factory

    def send(em):
        key = em.reg("r2")
        messages.append((key, em.read(em.reg("r3"), 1 if key == 0x62 else 24)))
        return 0

    e.stubs[0x530EF074] = send
    e.watch[0x5312C214] = lambda em: seen.append(em.reg("r2"))
    e.watch[0x5312C250] = lambda em: seen.append(em.reg("r1"))
    digest, counts = sha256(), Counter()

    def test(p, q, family=3, lens=0, correction=None, scale=None, decision=False):
        e.w8(src+0x2E, family)
        e.u.mem_write(src+0x2C, pack("<H", lens))
        e.w8(src+0x2F, 4 if scale is not None else 0)
        e.w8(comm+0x4F, scale or 0)
        e.w8(comm+0x40, p)
        e.w8(comm+0x46, q)
        e.call(0x5315F56C, src, limit=4000)
        e.call(0x5302D01C, obj, limit=4000)
        snap = e.read(ctx+0x18, 176)
        require(snap == e.read(info+4, 176) and snap[0x30:] == e.read(comm+0x3E, 128),
                "producer and decision snapshot")
        require(snap[0x1E:0x21] == bytes([p & 7, p >> 3, q]) and
                (snap[0x32], snap[0x38]) == (p, q), "coupled fields")
        require(e.read(ctx+0xC8, 8) == pack("<4H", 1, 0, 0, 0), "initial flags")
        first = 5*(p >> 3) - 50
        second = max(first, -10) + 10*(5, 4, 6, 7, 2, 3, 1, 0)[p & 7]
        level = 0 if family == 0 else 1 if second < 0 else 2 if second <= 31 else 3
        e.call(0x5315F7E0, src, raw, limit=4000)
        require(e.read(raw, 128) == snap[0x30:] and e.read(raw+0xA0, 2) == pack("<H", level),
                "separate range classification")
        mm = nominal(q) if family > 2 else 0
        if correction is not None:
            mm = correction
        factor = 10
        if scale is not None:
            factor = (10, 12, 14, 17, 20, 24, 28, 34)[((2*scale+4) >> 3) & 7]
        numerator = mm * factor * 10
        mm = numerator // 100
        require(e.call(0x5310A3E8, 0, info+4, limit=300) == mm, "integer focal value")
        require(e.call(0x52F15734, 0, packet, limit=4000) == 8, "metadata count")
        words = unpack("<8i", e.read(packet, 32))
        require(words == (family, 0, int(scale is not None), lens, numerator, 100, second, first),
                "independent eight-word metadata")
        counts["producer"] += 1
        digest.update(pack("<BB8i", p, q, *words))
        if decision:
            # Fixed controls: first=0, second=0/40/60. Restrict to identified log indices.
            require(mm < 256 and first == 0 and second in (0, 40, 60), "decision domain")
            seen.clear()
            messages.clear()
            e.call(0x5302C5F0, obj, out, limit=10000)
            delta = (200+second)//2 - (10*lut[mm] >> 8) if second else None
            expected = 5 if delta is None or delta <= 46 else 4 if second == 60 and delta > 64 else 0
            require(seen == ([lut[mm]] if delta is None else [lut[mm], delta]), "adjustment")
            require(messages == [(0x62, bytes([expected])), (0x63, pack("<6f", *scores))],
                    "scene and scores")
            counts["decision"] += 1
            digest.update(messages[0][1])
            return [p, q, mm, first, second, delta, expected]
        return level

    levels = Counter(test(v, v) for v in range(256))
    for family in range(3):
        test(82, 65, family)
    special = []
    for family, lens, code, value in ((3, 35, 184, 28), (4, 24, 125, 77),
                                       (5, 13, 117, 70), (6, 5, 78, 200)):
        test(82, code, family, lens, correction=value)
        test(82, code, family, lens+1)
        test(82, code+1, family, lens)
        special.append([family, lens, code, nominal(code), value])
    for index in range(8):
        test(82, 73, scale=4*index)
    rows = [test(p, q, decision=True) for p, q in ((87, 65), (81, 65), (82, 65),
                                                    (82, 153), (82, 157))]
    require([row[-1] for row in rows] == [5, 0, 4, 4, 0], "controls")
    require(not e.bad_access and not e.asserts, "ARM status")
    return {
        "producer": "0x5315f56c -> 0x531628ac -> 0x531628f8 -> 0x5302d01c",
        "source": "LromCommunication +0x3e and +0x7e (64 bytes each) -> snapshot +0x30,+0x70",
        "aliases": "p=+0x40 -> +0x1e=p&7,+0x1f=p>>3,+0x32=p. q=+0x46 -> +0x20=+0x38=q",
        "flags": "+0x30 u16 is 0 after 0x53161fec and 1 after 0x53161e50",
        "metadata": "0x52f15734 words 4..7 = numerator,100,second,first",
        "range": "0x5315f7e0 +0xa0: family 0 -> 0, else second <0, 0..31, >31 -> 1,2,3",
        "range_counts_family3": [levels[i] for i in (1, 2, 3)],
        "integer_reader": "0x5310a3e8", "numerator_reader": "0x5310a510",
        "sweep": "256 diagonal (p=q) inputs, family 3, lens ID 0",
        "special_columns": ["family", "lens_id", "q", "base_mm", "corrected_mm"],
        "special": special, "scale_tenths_at_0_4_to_28": [10, 12, 14, 17, 20, 24, 28, 34],
        "log_table": "0x53a5fbf8 u16[0..255] = floor(256*log2(max(1,mm)))",
        "synthetic": {"scores": scores, "a_b_c_d": [0, 0, 0, 0], "family": 3, "lens_id": 0},
        "columns": ["p", "q", "mm", "first", "second", "delta_if_used", "key_0x62"],
        "controls": rows, "cases": dict(counts), "cases_sha256": digest.hexdigest(),
        "scope": "Synthetic LromCommunication inputs, initialized service pointers and queue stub. "
                 "No distance units, live flag updates or log formula above 255 assumed.",
    }

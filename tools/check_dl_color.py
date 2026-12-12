"""K-3 III 2.20 scene byte to Auto Select, in bounded ARM replays.

Uses synthetic service objects and a supplied scene code. The event and the
shooting buffer are handed between separate calls. This is not a replay of
camera scheduling, sensor exposure, DSP inference or JPEG production.
"""
import gc
from hashlib import sha256
from struct import unpack


ON_SET = 0x52EDE598
SNAPSHOT = 0x52D3B368
SELECT = 0x53127B28
LOOKUP = 0x53141D98
TABLES = (0x53C181D8, 0x53C1827C)
WIDTH = 0x2768
SCENE = 0x500
SNAP_FLAG = 0x25F5
EXPECTED = (2, 3, 4, 4, 4, 1, 3, 2, 4, 2)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def colour_bytes(result):
    """Compare coefficients and curves, excluding any object pointers."""
    reg = result.registers
    return (reg.cc0.astype("<i2").tobytes() + reg.yc.astype("<i2").tobytes() +
            result.gamma_curve.astype("<u2").tobytes() +
            b"".join(result.channel_curves[ch].astype("<u2").tobytes() for ch in "rgby"))


def _exercise(fw, rtos, code, rows):
    tuning = fw.StillTuning(rtos)
    e = tuning.e
    common, pair, a, b, factory, owner, context, event, live, movie = (
        e.alloc(n) for n in (0x800, 0x40, 2*WIDTH, 2*WIDTH, 0x100, 0x400,
                             0x12000, 0x100, 0xA000, 0x800))
    base = tuning.shooting_info
    still = base + fw.STILL_BLOCK
    cache = context + 0xBA08
    # Two identical starting states, distinct from the scene being tested.
    other = (code + 1) % 10
    for buf in (a, b):
        e.w8(buf + SCENE, other)
        e.w8(buf + SNAP_FLAG, 1)
    for p, v in ((0x54782214, 1), (0x54782218, common), (common + 0x518, pair),
                 (pair, a), (pair+4, b), (event+0x80, base), (factory+4, owner),
                 (0x545FC6B4, 1), (live+0x454, context), (movie+0x5BC, base)):
        e.w32(p, v)
    e.w8(cache + SCENE, other)
    e.w8(base + SCENE, other)
    e.w8(still + SCENE, 0xFE)

    queue, copies, lookups = [], [], []

    def capture(em):
        queue.append((em.reg("r0"), em.reg("r2"), em.reg("r3"), em.r32(em.reg("sp"))))
        return 0

    def stop(em):
        em.u.reg_write(em._reg.UC_ARM_REG_PC, fw.STOP)

    def regs(em, **values):
        for key, value in values.items():
            em.u.reg_write(getattr(em._reg, "UC_ARM_REG_" + key), value)

    def bind(em):
        require(em.reg("r0") == 1 and em.read(em.reg("r1"), 19) == b"m_CommonPropertyIf\0",
                "live view property binding")
        stop(em)

    def traced_copy(em):
        length = em.reg("r2")
        if length in (WIDTH, 2*WIDTH):
            copies.append((em.reg("r0"), em.reg("r1"), length))

    def lookup(em):
        lookups.append((em.reg("r1"), em.reg("r2"), em.reg("r6")))

    # Omit queue delivery, locking, property notifications and factory lookup
    # unrelated to the selected shooting-info branch. Both copies and the
    # swap between property buffers execute in the original ARM code.
    e.stubs.update({0x530EF074: capture, 0x530F1A68: 0, 0x530F1BBC: 0,
                    0x52EDE4D8: 0, 0x52D3DE0C: factory})
    e.watch.update({
        0x52D335D8: lambda em: regs(em, R4=context, R5=0, R6=0),
        0x52D33604: bind,
        0x52D2B3E8: lambda em: regs(em, R4=live, R5=event, R7=live + 0x9000),
        0x52D3B440: stop,
        0x52E4E218: lambda em: regs(em, R4=movie, R6=event, R7=0x552),
        0x52E4E270: stop,
        0x526AAC80: traced_copy, LOOKUP: lookup,
    })
    e.call(0x52D335D8, limit=200)
    require(e.r32(context + 0x24) == common, "property instance")
    e.call(0x52ED3798, common, code, limit=1000)
    require(len(queue) == 1, "property event count")
    receiver, key, data, release = queue[0]
    require((receiver, key, e.r8(data), release) == (common, 0x62, code, 1), "event byte")
    e.call(ON_SET, receiver, key, data, release, limit=50000)
    require(copies == [(a, b, 2*WIDTH)] and (e.r32(pair), e.r32(pair+4)) == (b, a),
            "active property buffer swap")
    require(e.read(a, 2*WIDTH) == e.read(b, 2*WIDTH) and
            e.r8(b + SCENE) == e.r8(b + WIDTH + SCENE) == code, "scene bytes")

    # Only the matching branch refreshes the cache. With a mismatch the
    # active scene still exists in the temporary copy, but is not used.
    for match in (0, 1):
        e.w8(live + 0x9988, match)
        copies.clear()
        e.call(0x52D2B3E8, limit=80000)
        expected = [(0x545F9F30, b, WIDTH)]
        if match:
            expected.append((cache, 0x545F9F30, WIDTH))
        expected.append((still, cache, WIDTH))
        require(copies == expected and e.r8(0x545F9F30 + SCENE) == code, "snapshot copies")
        require(e.read(still, WIDTH) == e.read(cache, WIDTH) and
                e.r8(still + SCENE) == (code if match else other), "cached scene")

    def select(stage, expected_code):
        e.w8(tuning.info + fw.INFO_STAGE, stage)
        lookups.clear()
        e.call(SELECT, tuning.obj, tuning.info, limit=10000)
        block = still if stage else base
        require(lookups == [(expected_code, int(stage == 2), block)], "table or block selection")
        selected = unpack("<9H", e.read(tuning.obj + 0x1F6, 18))
        require(selected == tuple(rows[expected_code]), "selected mode and eight settings")
        dest = 0x3AB37 if stage else 0x3AB28
        require(e.read(base + dest, 9) == rows[expected_code], "packed settings")

    select(0, other)
    select(1, code)
    select(2, code)
    copies.clear()
    e.call(0x52E4E218, limit=50000)
    require(copies == [(base, still, WIDTH)] and e.read(base, WIDTH) == e.read(still, WIDTH),
            "SetupMovieMain bounded copy")
    select(0, code)
    # With a fixed mode, the scene lookup is not entered.
    e.w8(tuning.info + fw.INFO_STAGE, 1)
    e.w8(still + fw.MODE, 1)
    lookups.clear()
    e.call(SELECT, tuning.obj, tuning.info, limit=10000)
    require(not lookups and e.r8(tuning.obj + 0x1F6) == 1, "manual-mode control")
    e.w8(still + fw.MODE, 0)
    require(not e.bad_access and not e.asserts, "snapshot replay")
    # The existing Make harness supplies neutral sliders and nominal gain.
    # It does not write the scene field.
    auto = tuning.make(0)
    require(lookups == [(code, 0, still)] * 2 and not auto.asserts and not e.bad_access,
            "Auto Select in still Make")
    return colour_bytes(auto)


def verify(decoded: bytes) -> dict:
    import k3iii_tuning_emulator as fw

    rtos = decoded[fw.RTOS_OFFSET:fw.RTOS_OFFSET + fw.RTOS_SIZE]
    require(sha256(rtos).hexdigest() == fw.RTOS_SHA256, "expected K-3 III 2.20 RTOS")
    table = [rtos[addr-fw.BASE:addr-fw.BASE+90] for addr in TABLES]
    require(table[0] == table[1], "scene tables differ")
    rows = [table[0][i:i+9] for i in range(0, 90, 9)]
    require(tuple(row[0] for row in rows) == EXPECTED, "mode mapping")
    require(rows[8][:2] + rows[8][3:] == rows[2][:2] + rows[2][3:] and
            rows[8][2] == rows[2][2] + 1 == 5, "hue difference")
    names = {v: k for k, v in fw.MODES.items()}
    direct, cases = {}, []
    for code, row in enumerate(rows):
        auto = _exercise(fw, rtos, code, rows)
        gc.collect()  # release emulator callbacks from each independent case
        sliders = dict(zip(fw.SLIDERS, (v - 4 for v in row[1:7])))
        if row not in direct:
            manual = fw.StillTuning(rtos).make(row[0], **sliders)
            require(not manual.asserts, "manual Make")
            direct[row] = colour_bytes(manual)
            gc.collect()
        require(auto == direct[row], "automatic and explicit colour outputs")
        cases.append({"scene": code, "custom_image": names[row[0]], "mode": row[0],
                      "hue": sliders["hue"], "contrast": sliders["contrast"],
                      "colour_sha256": sha256(auto).hexdigest()})
    require(len(set(direct.values())) == 5, "colour output combinations")
    return {
        "event": {"wrapper": "0x52ed3798", "key": "0x62", "on_set": hex(ON_SET),
                  "handler": "0x52ecc0b0", "swap": "0x52edfa40", "state_offsets": ["0x500", "0x2c68"]},
        "snapshot": {"binding": "0x52d335d8", "update": hex(SNAPSHOT), "copy_bytes": WIDTH,
                     "match_offset": hex(SNAP_FLAG), "cache_offset": "0xba08",
                     "still_offset": hex(fw.STILL_BLOCK), "movie_copy": "0x52e4e26c",
                     "match_refreshes": 10, "mismatch_retains_prior_scene": 10},
        "auto_select": {"selector": hex(SELECT), "mode_lookup": hex(LOOKUP),
                        "tables": [hex(t) for t in TABLES], "stage_0_block": "0x0",
                        "stage_1_2_block": hex(fw.STILL_BLOCK), "alternate_table_stage": 2,
                        "matched_setting_rows": 40, "manual_controls": 10},
        "colour": {"make": hex(fw.MAKE_STILL), "auto_matches_explicit_settings": len(cases),
                   "distinct_outputs": len(set(direct.values())),
                   "digest_layout": "CC0 and YC s16le, then gamma and R,G,B,Y curves u16le",
                   "cases": cases},
        "scope": "Synthetic scene byte and services. Original event, dispatch, swap, live-view "
                 "copy, movie copy and selector run in separate calls with the same shooting "
                 "buffer. Manual event delivery and stage selection. Still Make uses the existing "
                 "colour harness and nominal gain. No proof of physical timing, scene labels, "
                 "inference accuracy, AF behavior or JPEG output.",
    }

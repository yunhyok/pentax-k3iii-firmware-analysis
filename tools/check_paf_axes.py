"""K-3 III 2.20. Match the named PAF filters to logical positions.

The harness supplies initialized control objects, enumerates every area,
and records candidates immediately before scoring. The score and subsequent
ranking (including f28Only) are deliberately skipped. No physical sensor test.
"""

from collections import Counter
from hashlib import sha256
from struct import pack


def require(ok, label):
    if not ok:
        raise ValueError("PAF axes: " + label)


def verify(decoded: bytes) -> dict:
    import k3iii_tuning_emulator as fw

    rtos = decoded[fw.RTOS_OFFSET : fw.RTOS_OFFSET + fw.RTOS_SIZE]
    require(sha256(rtos).hexdigest() == fw.RTOS_SHA256, "RTOS hash")
    e = fw.Emulator(rtos)

    def set_reg(c, reg, value):
        c.u.reg_write(getattr(c._reg, "UC_ARM_REG_" + reg), value)

    def stop(c):
        set_reg(c, "PC", fw.STOP)

    # Already-initialized factory and option singletons. Run both sides
    # of the pointer handoff in bounded ARM slices.
    e.w32(0x545C5888, 1)
    e.w32(0x545C6E64, 1)
    factory = e.call(0x52C739F8)
    options = e.call(0x52C78D10)
    require((factory, options) == (0x545C588C, 0x545C6E6C), "service pointers")
    e.watch[0x52C73940] = lambda c: set_reg(c, "R4", factory)
    e.watch[0x52C73950] = stop
    e.call(0x52C73940, limit=100)
    require(e.r32(factory + 16) == options, "option binding")
    e.watch[0x52CD16B8] = stop
    e.call(0x52CD1698, limit=100)
    require(e.r32(0x545E2790) == options, "algorithm binding")
    names = ["horizontalOnly", "verticalOnly", "f28Disable", "f28Only"]
    tags = [0x53884CC4, 0x53884CD8, 0x53884CEC, 0x53884CFC]
    for address, name in zip(tags, names):
        require(
            e.read(address, len(name) + 1) == (name + ":").encode(), "display label"
        )
    observed = []

    def capture(c):
        observed.append((c.reg("r0"), c.reg("r1")))
        return 0

    e.stubs[0x530FCD50] = capture
    e.watch[0x52553CD8] = stop
    e.u.mem_write(options + 0xFBC, bytes([1, 2, 3, 4]))
    e.call(0x52553C88, limit=500)
    require(observed == list(zip(tags, range(1, 5))), "printed field order")
    # ARM reading paths are also checked independently of the option loop.
    ids = range(207)
    areas = [e.call(0x52F12690, 0, i, limit=150) for i in ids]
    grid = list(e.read(0x5389B1D0, 101))
    require(set(areas) == set(range(101)) and len(set(grid)) == 101, "area coverage")
    require(
        [grid[k] for k in areas] == list(e.read(0x5389B090, 207)), "candidate geometry"
    )
    h = {i for i in ids if e.call(0x52CA6040, 0, i, limit=160)}
    v = set(ids) - h
    fast = {i for i in ids if e.call(0x52CA5FF4, 0, i, limit=160)}
    require([len(h), len(v), len(fast)] == [90, 117, 15] and fast <= h, "class sizes")
    scale = [int.from_bytes(e.read(0x5388E2B4 + 2 * i, 2), "little") for i in ids]
    require(
        {i for i in ids if scale[i] <= 125} == fast
        and min(scale[i] for i in set(ids) - fast) == 310,
        "scale groups",
    )
    # Supply all 101 areas as the search order. The original inverse table
    # may visit the same block from several search areas. Count both visits
    # and unique block IDs. Preserve the original in-area iteration order.
    frame = e.alloc(0x200) + 0x1C0
    order, out, obj = (e.alloc(0x200) for _ in range(3))
    e.u.mem_write(order, pack("<101H", *range(101)))
    e.w32(frame - 0xA4, order)
    e.w32(frame - 0x80, obj)

    def start(c):
        set_reg(c, "R11", frame)
        set_reg(c, "R10", out)

    def selected(c):
        accepted.append((c.r8(frame - 0x5E), c.r8(out + 3)))
        set_reg(c, "PC", 0x52CC3D3C)

    e.watch[0x52CC3B08] = start
    e.watch[0x52CC3BE4] = selected
    e.watch[0x52CC3D58] = stop
    detail = {}
    baseline = []
    for mode, flags, desired in (
        ("all", [0, 0, 0, 0], set(ids)),
        ("horizontalOnly", [1, 0, 0, 0], h),
        ("verticalOnly", [0, 1, 0, 0], v),
        ("f28Disable", [0, 0, 1, 0], set(ids) - fast),
        ("both_only_flags", [1, 1, 0, 0], set()),
        ("horizontal_without_f28", [1, 0, 1, 0], h - fast),
    ):
        accepted = []
        e.u.mem_write(options + 0xFBC, bytes(flags))
        e.call(0x52CC3B08, limit=160000)
        if mode == "all":
            baseline = accepted.copy()
            require(
                len(baseline) == 415 and len(set(baseline)) == 415, "search positions"
            )
            require(
                all((area, i) in baseline for i, area in enumerate(areas)),
                "own area visited",
            )
        require(
            accepted == [(a, i) for a, i in baseline if i in desired],
            "pre-score filter",
        )
        require({i for a, i in accepted} == desired, "candidate set")
        detail[mode] = [len(accepted), len(desired), len({areas[i] for i in desired})]

    ah, av, af = ({areas[i] for i in group} for group in (h, v, fast))
    require(ah & av == set(range(25)) and ah | av == set(range(101)), "two directions")
    require(ah == set(range(25)) | set(range(41, 61)), "H areas")
    require(av == set(range(41)) | set(range(61, 101)), "V areas")
    require(
        {(grid[i] % 19 - 1, grid[i] // 19 - 1) for i in af}
        == {(x, y) for x in (7, 8, 9) for y in (2, 4, 6)},
        "F2.8 geometry",
    )
    require(not e.asserts and not e.bad_access, "emulator status")
    return {
        "flags_start": "0xfbc",
        "flags": names,
        "display": "0x52553c88",
        "search": "0x52cc3b08",
        "inverse_table_reader": "0x52cd1b74",
        "direction_test": "0x52ca6040",
        "f28_test": "0x52ca5ff4",
        "columns": ["pre_score_visits", "blocks", "primary_areas"],
        "filters": detail,
        "search_area_multiplicity": {
            str(k): n
            for k, n in sorted(
                Counter(Counter(i for a, i in baseline).values()).items()
            )
        },
        "both": len(ah & av),
        "horizontal_alone": len(ah - av),
        "vertical_alone": len(av - ah),
        "f28_areas": sorted(af),
        "f28_selectable": sorted(af & set(range(41))),
        "scope": "Original accessor and pre-score slices, synthetic flags and all-area traversal. "
        "Primary assignments differ from inverse search coverage. f28Only ranking not tested. "
        "No physical line orientation or lens-specific activation assumed.",
    }

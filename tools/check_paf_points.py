"""K-3 III 2.20 optical viewfinder (OVF) point selection, entirely in RAM.

Inputs are authored event and controller objects. Stop at the notification
boundary after the original coordinate setter. No live AF or sensor test.
"""
from hashlib import sha256

import k3iii_tuning_emulator as fw

IMAGE = "7ff301d585ef7adcd620a15575faa39b4227cc5a27eaa8d754efe50f667a30f9"
BLOCK_TO_AREA, REDUCE = 0x52F12690, 0x52F12774
AREA_TO_OVF, OVF_TO_AREA = 0x52C7909C, 0x52C790CC
EVENT, NOTIFY = 0x5282FB74, 0x5282F904


def require(ok, label):
    if not ok:
        raise ValueError("OVF point check failed: " + label)


def verify(decoded: bytes) -> dict:
    require(sha256(decoded).hexdigest() == IMAGE, "decoded SHA-256")
    rtos = decoded[fw.RTOS_OFFSET:fw.RTOS_OFFSET + fw.RTOS_SIZE]
    require(sha256(rtos).hexdigest() == fw.RTOS_SHA256, "RTOS SHA-256")
    e = fw.Emulator(rtos)
    for addr, name in ((0x538F3660, b"ConvertBlockIdToAreaId"),
                       (0x53885700, b"ConvertFromOvfFocusPointToPafAreaId"),
                       (0x53885810, b"ConvertFromPafAreaIdToOvfFocusPoint"),
                       (0x5360A594, b"Controller/OvfAfPointSetController.cpp")):
        require(e.read(addr, len(name) + 1) == name + b"\0", "labels")

    # Independent routes from PAF block to the 19-column mask grid.
    direct = e.read(0x5389B090, 207)
    grid = e.read(0x5389B1D0, 101)
    areas = [e.call(BLOCK_TO_AREA, 0, i, limit=100) for i in range(207)]
    require(set(areas) == set(range(101)) and len(set(grid)) == 101, "area coverage")
    require(bytes(grid[i] for i in areas) == direct, "both block routes")
    require(e.call(BLOCK_TO_AREA, 0, 208, limit=100) == 102, "no block")

    # OVF coordinates below are (column, row). The converter stores row first.
    pair, result = e.alloc(8), e.alloc(8)
    points = {}
    mask = e.read(0x5366C2E4, 153)
    require(mask == e.read(0x5366C380, 153) == e.read(0x5366C41C, 153), "mask copies")
    for row in range(9):
        for col in range(17):
            e.u.mem_write(pair, bytes((row, col)))
            e.w8(result, 255)
            e.call(OVF_TO_AREA, 0, pair, result, limit=100)
            area = e.r8(result)
            require(mask[17 * row + col] == int(area < 41), "selection mask")
            if area == 102:
                continue
            require(area < 101 and area not in points, "unique area")
            e.u.mem_write(pair, b"\xff\xff")
            e.call(AREA_TO_OVF, 0, area, pair, limit=100)
            require(e.read(pair, 2) == bytes((row, col)), "OVF round trip")
            require(grid[area] == 19 * (row + 1) + col + 1, "OVF to grid")
            points[area] = (col, row)
    require(len(points) == 101 and points[12] == (8, 4), "center and area count")
    selectable = {points[i] for i in range(41)}
    row_counts = [sum(y == row for x, y in selectable) for row in range(9)]
    require(row_counts == [7, 0, 9, 0, 9, 0, 9, 0, 7], "selection row counts")

    require({points[i] for i in range(25)} == {(x, y) for y in range(0,9,2) for x in range(4,13,2)},
            "inner five columns")
    require(selectable == {(x,y) for y in range(0,9,2) for x in range(0,17,2)
                            if (x not in (0,16) or y not in (0,8))}, "manual geometry")
    require([areas[k] for k in (10,38,12,26,40)] == [10,10,12,12,12], "map control points")
    require([points[k] for k in (10,12)] == [(4,4),(8,4)], "OVF control points")

    # The reduction is a separate lookup. Test geometric consistency without
    # inferring how the firmware resolves ties or uses the result elsewhere.
    distances = []
    for area, (x, y) in points.items():
        target = e.call(REDUCE, 0, area, limit=100)
        require(target < 41 and (area >= 41 or target == area), "reduction")
        costs = [(x - points[i][0])**2 + (y - points[i][1])**2 for i in range(41)]
        require(costs[target] == min(costs), "minimum squared OVF grid distance")
        distances.append(costs[target])

    # Replay the eight direction codes at each selectable point. Both
    # controller IDs use the original getter, bounds check, table and setter.
    obj, event = e.alloc(0x200), e.alloc(16)
    e.w32(event, 0x1C2)
    e.stubs[NOTIFY] = 0
    moves = [(0,-2), (0,2), (-2,0), (2,0), (-2,-2), (2,-2), (-2,2), (2,2)]
    checks = []
    for mode in (0x02000071, 0x02000072):
        e.w32(obj + 4, mode)
        edges = {p: set() for p in selectable}
        for x, y in selectable:
            for code, (dx, dy) in enumerate(moves):
                e.w32(obj + 0x1A8, x)
                e.w32(obj + 0x1AC, y)
                e.w32(event + 4, code)
                e.call(EVENT, obj, event, limit=200)
                actual = (e.r32(obj + 0x1A8), e.r32(obj + 0x1AC))
                target = (x + dx, y + dy) if mode == 0x02000071 else (x - dy, y + dx)
                require(actual == (target if target in selectable else (x, y)), "direction event")
                if actual != (x, y):
                    edges[x, y].add(actual)
        seen = {points[12]}
        while True:
            reached = seen.union(*(edges[p] for p in seen))
            if reached == seen:
                break
            seen = reached
        require(seen == selectable, "reachability from center")
        accepted = sum(map(len, edges.values()))
        checks.append({"controller": hex(mode), "changed": accepted,
                       "unchanged": 41*8 - accepted, "reachable": len(seen)})
    require(not e.asserts and not e.bad_access, "ARM replay")
    return {
        "blocks": len(areas), "areas": len(points), "ovf_shape_rows_columns": [9, 17],
        "unused_ovf_cells": 153 - len(points), "selectable_area_ids_inclusive": [0, 40],
        "selectable_by_row": row_counts, "blocks_on_selectable_points": sum(i < 41 for i in areas),
        "center": {"area": 12, "column": 8, "row": 4, "grid_bit": grid[12]},
        "reduction_squared_grid_distance": {str(d): distances.count(d) for d in sorted(set(distances))},
        "direction_events": checks,
        "scope": "Original ARM converters and event handler, authored RAM state. "
                 "Notification stubbed. Grid spacing is logical. No physical AF test.",
    }

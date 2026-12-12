"""Derive SRIC RAM layout relations from published startup measurements."""


def require(ok, label):
    if not ok:
        raise ValueError("SRIC memory layout: " + label)


def number(value):
    return int(value, 0) if isinstance(value, str) else value


def verify(peripherals: dict) -> dict:
    startup = peripherals["sric"]["startup"]
    require(len(startup) == 2, "two images")
    rows = []
    for image in startup:
        checks = {row["method"]: row for row in image["memory_checks"]}
        require(set(checks) == {"copy", "expand", "zero"}, "three regions")

        copy = checks["copy"]
        expand = checks["expand"]
        zero = checks["zero"]
        copy_start = number(copy["destination"])
        expand_start = number(expand["destination"])
        zero_start = number(zero["destination"])
        initial_sp = number(image["initial_sp"])
        copy_end = copy_start + copy["bytes"]
        expand_end = expand_start + expand["bytes"]
        zero_end = zero_start + zero["bytes"]
        require(expand_end == zero_start, "expanded data touches BSS")
        require(zero_end == initial_sp, "BSS ends at initial SP")
        require(copy_end <= expand_start, "copy before expanded data")

        rows.append(
            {
                "vector_offset": image["vector_offset"],
                "initial_sp": initial_sp,
                "copy_start": copy_start,
                "copy_end": copy_end,
                "gap_after_copy": expand_start - copy_end,
                "expand_start": expand_start,
                "expand_end": expand_end,
                "zero_start": zero_start,
                "zero_end": zero_end,
                "tail_bytes": expand["bytes"] + zero["bytes"],
                "span_from_0x20000010": initial_sp - 0x20000010,
            }
        )

    require(
        [(row["gap_after_copy"], row["tail_bytes"]) for row in rows]
        == [(29136, 13512), (28, 13672)],
        "published gaps and tails",
    )
    require(
        [row["span_from_0x20000010"] for row in rows] == [47800, 15608],
        "RAM spans",
    )
    return {
        "images": rows,
        "expand_touches_zero": True,
        "zero_ends_at_initial_sp": True,
        "scope": (
            "Derived from published SRIC startup replay results. It does not "
            "identify the MCU, prove physical RAM capacity, or re-run the "
            "firmware in this environment."
        ),
    }

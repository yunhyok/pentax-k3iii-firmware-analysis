"""Resolve type-3 scale and position corrections using public rounded readings.

The search assumes the same short path, step-100 signals and three input
levels as the measured service cases. It does not recover raw coefficients.
Only verify() needs firmware. analyze() runs on the public record alone.
"""

from itertools import combinations, product
from math import prod
from struct import unpack_from


def require(ok, label):
    if not ok:
        raise ValueError("PAF inverse: " + label)


def predict(params, bias, level):
    sf, low, high = params
    # Half-sample staggering. Signed division must truncate toward zero.
    shift = (1 if bias < 0 else -1) * (512 * abs(bias) // 100)
    shift += {15: low, 25: 0, 35: high}[level]
    return (-1 if shift < 0 else 1) * ((abs(shift) * sf + 256) // 512)


def candidates(data):
    scales = list(map(int, data["af"]["history"]["sf_histogram"]))
    temperatures = data["paf_temperature"]
    ranges = {
        g: (a, b, c, d) for g, m, a, b, c, d in temperatures["type3_ranges"] if m == 1
    }
    service = data["paf_service"]
    levels = service["temperature_inputs"]
    require(levels == [15, 25, 35] and len(scales) == 18, "search domain")
    fits = {}
    for row in service["candidates"]:
        a, b, c, d = ranges[row["group"]]
        samples = row["bias_and_slot2"]
        fits[row["candidate"]] = [
            p
            for p in product(scales, range(a, b + 1), range(c, d + 1))
            if all(
                [predict(p, x, t) for t in levels] == values for x, *values in samples
            )
        ]
    require(len(fits) == 9 and all(fits.values()), "original readings")
    return fits


def design(fits):
    # A trial separates a pair if it predicts different final integers.
    # Each bit denotes one within-candidate pair of competing solutions.
    pairs = [pair for options in fits.values() for pair in combinations(options, 2)]
    target = (1 << len(pairs)) - 1
    masks = {
        test: sum(
            1 << j
            for j, (a, b) in enumerate(pairs)
            if predict(a, *test) != predict(b, *test)
        )
        for test in product(range(-25, 26), (15, 25, 35))
    }
    useful = [t for t in masks if masks[t]]
    require(target not in masks.values(), "one trial sufficient")
    require(
        not any((masks[a] | masks[b]) == target for a, b in combinations(useful, 2)),
        "two trials sufficient",
    )
    triples = [
        p
        for p in combinations(useful, 3)
        if (masks[p[0]] | masks[p[1]] | masks[p[2]]) == target
    ]
    require(triples, "no separating triple")
    choice = min(triples, key=lambda p: (max(abs(x) for x, _ in p), p))
    return choice, {
        "grid_size": len(masks),
        "competing_pairs": len(pairs),
        "minimum_settings": len(choice),
        "separating_triples": len(triples),
        "settings": [list(t) for t in choice],
    }


def resolve(fits, settings, observations):
    expected = sorted(i for i, options in fits.items() if len(options) > 1)
    require([r[0] for r in observations] == expected, "probe IDs")
    final = dict(fits)
    for i, *values in observations:
        final[i] = [
            p for p in fits[i] if [predict(p, *test) for test in settings] == values
        ]
    require(all(len(rows) == 1 for rows in final.values()), "rounded reading mismatch")
    return {i: rows[0] for i, rows in final.items()}


def analyze(data, observations):
    fits = candidates(data)
    settings, result = design(fits)
    solved = resolve(fits, settings, observations)
    result.update(
        {
            "initial_counts": [[i, len(rows)] for i, rows in sorted(fits.items())],
            "joint_possibilities_before": prod(len(rows) for rows in fits.values()),
            "slot2_by_candidate": observations,
            "unique_after": len(solved),
            "scope": "Scale and two integer corrections, short type-3 path only. "
            "Grid of integer biases -25..25 and inputs 15, 25, 35.",
        }
    )
    return result


def verify(decoded, data):
    from hashlib import sha256

    import check_paf_service
    import k3iii_tuning_emulator as fw

    rtos = decoded[fw.RTOS_OFFSET : fw.RTOS_OFFSET + fw.RTOS_SIZE]
    require(sha256(rtos).hexdigest() == fw.RTOS_SHA256, "RTOS identity")
    fits = candidates(data)
    settings, _ = design(fits)
    observations = []
    for i, options in sorted(fits.items()):
        if len(options) > 1:
            row = check_paf_service.trial(rtos, i, probes=settings)
            reads = row["bias_and_slot2"]
            require(
                [x for x, value in reads] == [x for x, level in settings],
                "signal order",
            )
            observations.append([i] + [value for x, value in reads])
    # Look up the raw tables only after the inverse problem is solved.
    for i, params in resolve(fits, settings, observations).items():
        sf = unpack_from("<H", rtos, 0x5388E2B4 - fw.BASE + 2 * i)[0]
        slopes = unpack_from("<hh", rtos, 0x5388DC3C - fw.BASE + 8 * i)
        corrections = tuple(int(100 * s / 320) for s in slopes)
        require(params == (sf, *corrections), "independent initialization table check")
    return analyze(data, observations)

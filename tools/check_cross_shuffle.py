"""K-3 Mark III 2.20 still Cross Processing: input writer and shuffle.

Replay the original ARM Make routine. Only the two-word time service is
replaced in addition to the standard still-tuning harness. The model derives
the path, record and RGB permutation independently from the supplied byte.
"""
import argparse
from collections import Counter
import gc
from hashlib import sha256
import itertools
import json
import math
from pathlib import Path
import struct

import k3iii_tuning_emulator as fw
from check_cross_processing import FLAGS, LUT_POINTERS, SELECT, require, transform
from check_cross_presets import DISPATCH, RECORD_INPUT

CLOCK = 0x525B72EC
SEED = 0x526ABCD8
DRAW_RETURN = 0x526ABD34
CHOOSE = 0x5313E070
RECORD = 0x5313E1E0
MODE = fw.MODES["cross-processing"]
DIVISORS = (8, 9, 10, 11, 12)
PERMUTATIONS = tuple(itertools.permutations(range(3)))
FINISHES = (1, 2, 3, 4, 5, 6, 7, 9, 10)


def predict(low_byte):
    """Return the independent shuffle prediction and the actual draws required."""
    if not 0 <= low_byte <= 255:
        raise ValueError("expected an unsigned byte")
    state = low_byte * 100
    draws = []

    def draw():
        nonlocal state
        state = (6364136223846793005 * state + 1) % (1 << 64)
        value = (state >> 32) & 0x7fffffff
        draws.append(value)
        return value

    def normal_pair():
        x = draw()
        while x == 0:
            x = draw()
        radius = math.sqrt(-2 * math.log(x / 2147483647))
        angle = draw() / 2147483647 * 6.2831853076
        return (abs(int(radius * math.sin(angle) * 1000)),
                abs(int(radius * math.cos(angle) * 1000)))

    permutation = normal_pair()[1] % 6
    bucket = int(draw() / 21474836.47)
    divisor = next((n for n in DIVISORS if bucket % n == 0), None)
    if divisor is not None:
        return draws, bucket, 0x58 + (divisor - 8) * 32, None
    mode = FINISHES[normal_pair()[0] % 9]
    sat = normal_pair()[0] % 9
    hue = normal_pair()[0] % 9
    key = 4 + normal_pair()[1] % 5
    contrast = normal_pair()[0] % 9
    sharpness = normal_pair()[0] % 5
    return draws, bucket, 0x38, (mode, sat, hue, key, contrast, sharpness, *PERMUTATIONS[permutation])


def fields(raw):
    params = struct.unpack("<14H3B", raw)
    return (*params[:5], params[8], *params[14:])


def sweep_one(rtos, tables, low_byte):
    draws, bucket, offset, expected = predict(low_byte)
    tuning = fw.StillTuning(rtos)
    e = tuning.e
    for flag in FLAGS:
        e.w8(tuning.info + flag, 1)
    codes, seeds, randoms, buckets, picks, outputs = [], [], [], [], [], []

    def clock(em):
        em.w32(em.reg("r0"), 0x12345678)
        em.w32(em.reg("r0") + 4, 0xABCD0000 | low_byte)
        return 0

    def capture(em):
        base = em.reg("r4")
        record = em.reg("r5")
        picks.append((record - base, fields(em.read(record, 31))))

    def output(em):
        p = em.r32(em.reg("r0") + 0x34)
        outputs.append(fields(em.read(p, 31)))

    e.stubs[CLOCK] = clock
    e.watch[DISPATCH] = lambda em: codes.append(em.r8(tuning.shooting_info + RECORD_INPUT))
    e.watch[CHOOSE] = lambda em: codes.append(em.reg("r1"))
    e.watch[SEED] = lambda em: seeds.append(em.reg("r0"))
    e.watch[DRAW_RETURN] = lambda em: randoms.append(em.reg("r0"))
    e.watch[0x5313E76C] = lambda em: buckets.append(em.reg("r1"))
    e.watch[RECORD] = capture
    e.watch[SELECT] = output
    result = tuning.make(MODE)
    label = f"clock byte {low_byte}"
    require(not result.asserts and not e.bad_access and codes == [1, 0], label + " writer")
    require(seeds == [100 * low_byte] and randoms == draws, label + " PRNG")
    require(buckets == [bucket] and len(picks) == 1 and picks[0][0] == offset, label + " route")
    record = picks[0][1]
    require(outputs == [record], label + " selected record")
    if expected is not None:
        require(record == expected, f"{label} generated {record} != {expected}")
    indices = record[-3:]
    require(indices in PERMUTATIONS, label + " RGB order")
    curves = transform(result.gamma_curve, [tables[i] for i in indices])
    for key, curve in zip("rgby", curves):
        require(result.channel_curves[key].tolist() == curve, label + " curve " + key)
    return offset, record, draws, b"".join(struct.pack("<256H", *c) for c in curves)


def replay(rtos):
    tables = [fw.read_table(rtos, x, 256, "H") for x in fw.read_table(rtos, LUT_POINTERS, 3, "I")]
    routes, orders, modes = Counter(), Counter(), Counter()
    records, curves, stream = sha256(), sha256(), sha256()
    fingerprints, distinct = [], set()
    n = 0
    for byte in range(256):
        offset, record, draws, packed = sweep_one(rtos, tables, byte)
        routes[hex(offset)] += 1
        orders["".join(map(str, record[-3:]))] += 1
        modes[str(record[0])] += 1
        distinct.add(record)
        fingerprints.append(sha256(packed).hexdigest())
        records.update(bytes(record))
        curves.update(packed)
        stream.update(struct.pack(f"<{len(draws)}I", *draws))
        n += len(draws)
        if byte % 8 == 7:
            gc.collect()
    require(len(routes) == 6 and len(orders) == 6, "branch coverage")
    return {
        "rtos_sha256": fw.RTOS_SHA256,
        "cases": sum(routes.values()),
        "routes": dict(sorted(routes.items())),
        "rgb_orders": dict(sorted(orders.items())),
        "distinct_settings": len(distinct),
        "distinct_rgby": len(set(fingerprints)),
        "base_modes": dict(sorted(modes.items())),
        "matched_prng_draws": n,
        "prng_u32le_sha256": stream.hexdigest(),
        "fields_u8_sha256": records.hexdigest(),
        "matched_rgby_values": len(fingerprints) * 4 * 256,
        "rgby_u16le_sha256": curves.hexdigest(),
        "rgby_sha256_by_counter": fingerprints,
        "scope": "Synthetic clock word, fresh still Make per byte with three flags set. No UI, hardware sampling distribution or JPEG.",
    }


def compare_reports(iii, ii):
    """Compare the two published sweeps without loading either firmware."""
    require(iii["rtos_sha256"] == fw.RTOS_SHA256 and
            ii["decoded_sha256"] == "1b87bf35b290e4b4e8910beb4055c34f97504b65e249ad65e5ccc0402bd14cfc",
            "unexpected image")
    a, b = (report["rgby_sha256_by_counter"] for report in (iii, ii))
    require(len(a) == len(b) == 256 and all(len(bytes.fromhex(h)) == 32 for h in a + b), "hashes")
    matching = [i for i in range(256) if a[i] == b[i]]
    fixed = {}
    for i, signature in enumerate(a):
        offset = predict(i)[2]
        if offset != 0x38:
            require(fixed.setdefault(offset, signature) == signature, "inconsistent fixed curve")
    return {"matching_inputs": matching, "distinct_iii": len(set(a)), "distinct_ii": len(set(b)),
            "shared_rgby": len(set(a) & set(b)), "matching_fixed_iii_offsets":
            [hex(off) for off in sorted(fixed) if fixed[off] in b]}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("decoded", type=Path, nargs="?")
    parser.add_argument("--reports", type=Path, nargs=2, metavar=("K3III", "K3II"),
                        help="compare the two evidence files offline")
    parser.add_argument("--compare", type=Path)
    args = parser.parse_args()
    if args.reports:
        if args.decoded or args.compare:
            parser.error("--reports is a separate offline check")
        evidence = compare_reports(*(json.loads(p.read_text(encoding="utf-8")) for p in args.reports))
    else:
        if not args.decoded:
            parser.error("provide decoded firmware or --reports")
        evidence = replay(fw.load_rtos(args.decoded))
        if args.compare:
            require(evidence == json.loads(args.compare.read_text(encoding="utf-8")), "record differs")
    print(json.dumps(evidence, indent=2))

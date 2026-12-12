"""Replay K-3 III 2.20 Cross Processing with synthetic still records.

No original code or lookup table is distributed. The common gamma curve is
an input from Make. The second lookup and the four outputs are modelled here.
"""

import argparse
from hashlib import sha256
import itertools
import json
from pathlib import Path
import struct

import k3iii_tuning_emulator as fw


FLAGS = (0x82BC, 0x82BD, 0x82C8)
SELECT = 0x5313DE2C
LUT_POINTERS = 0x54561AE0
SLOTS = ("rgb", "r", "g", "b")   # legacy harness names in increasing address order


def sample(table, x):
    index, fraction = divmod(int(x), 64)
    if index >= 255:
        return table[255]
    delta = (table[index + 1] - table[index]) * fraction
    return table[index] + (delta // 64 if delta >= 0 else -((-delta) // 64))


def transform(common, tables):
    rgb = [[sample(table, x) for x in common] for table in tables]
    y = [(77 * r + 150 * g + 29 * b) >> 8 for r, g, b in zip(*rgb)]
    return rgb + [y]


def require(condition, label):
    if not condition:
        raise ValueError(label)


def replay(rtos):
    addresses = fw.read_table(rtos, LUT_POINTERS, 3, "I")
    tables = [fw.read_table(rtos, address, 256, "H") for address in addresses]
    digest = sha256()
    controls = []
    counts = {"srgb": 0, "adobergb": 0}
    examples = {}
    total = 0
    split = 0

    def run(ids, flags, adobe):
        nonlocal total, split
        tuning = fw.StillTuning(rtos)  # avoid reuse of firmware state
        e = tuning.e
        for offset in flags:
            e.w8(tuning.info + offset, 1)
        if ids is not None:
            block = tuning.shooting_info + fw.STILL_BLOCK
            e.u.mem_write(block + 0x2669, bytes((1, 1, *ids)))
        seen = []

        def observe(em):
            record = em.r32(em.reg("r0") + 0x34)
            seen.append(tuple(em.read(record + 0x1C, 3)))

        e.watch[SELECT] = observe
        result = tuning.make(fw.MODES["cross-processing"], adobe_rgb=adobe)
        label = f"input={ids}, flags={flags}, adobe={adobe}"
        expected = ids if flags == FLAGS else (0, 0, 0)
        require(not result.asserts and seen == [expected], "selector " + label)
        curves = transform(result.gamma_curve, [tables[i] for i in expected])
        for c, curve, slot in zip("rgby", curves, SLOTS):
            require(result.channel_curves[c].tolist() == curve, c + " curve " + label)
            if not adobe:
                base = [min(1023, value >> 4) for value in curve]
                require(result.registers.gamma_full[slot].tolist() == base, slot + " base " + label)
            digest.update(struct.pack("<256H", *curve))
            digest.update(result.registers.gamma_table(slot).astype("<u2").tobytes())
        total += 1
        split += int(curves[0] != curves[1] or curves[1] != curves[2])
        return [v[32] for v in curves], list(seen[0])

    examples["baseline"], _ = run(None, (), False)
    for missing in FLAGS:
        flags = tuple(addr for addr in FLAGS if addr != missing)
        _, selected = run((0, 1, 2), flags, False)
        controls.append({"omitted": hex(missing), "selected": selected})
    for space in counts:
        for ids in itertools.product(range(3), repeat=3):
            values, _ = run(ids, FLAGS, space == "adobergb")
            counts[space] += 1
            if space == "srgb" and ids in ((0, 1, 2), (2, 1, 0)):
                examples["".join(map(str, ids))] = values
    return {
        "rtos_sha256": fw.RTOS_SHA256, "selector_pc": hex(SELECT),
        "lut_addresses": [hex(x) for x in addresses],
        "enabled_info_offsets": [hex(x) for x in FLAGS], "negative_controls": controls,
        "triples_by_space": counts, "runs": total, "runs_with_different_rgb": split,
        "matched_curve_values": total * 4 * 256,
        "matched_srgb_base_values": (total - counts["adobergb"]) * 4 * 256,
        "srgb_rgby_at_index_32": examples,
        "curve_and_expanded_register_sha256": digest.hexdigest(),
        "scope": "Synthetic inputs. Adobe RGB register encoding hashed only. No menu, RNG, ISP pixels or camera JPEG tested.",
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("decoded", type=Path)
    parser.add_argument("--compare", type=Path)
    args = parser.parse_args()
    evidence = replay(fw.load_rtos(args.decoded))
    if args.compare:
        require(evidence == json.loads(args.compare.read_text(encoding="utf-8")), "record differs")
    print(json.dumps(evidence, indent=2))

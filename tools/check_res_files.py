"""Account for the entire decoded K-3 Mark III 2.20 RES record in memory.

Run this second pass on decoded.bin, not on the 36-byte legacy RES slice.
The embedded paths are labels only. No embedded file is saved or executed.
"""
import argparse
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
from struct import Struct
import wave

RECORD = Struct("<8sHHI")
ENTRY = Struct("<32sI")
WORD = Struct("<I")


def require(ok, why):
    if not ok:
        raise ValueError(why)


def locate_res(data):
    pos = 0
    while pos + RECORD.size <= len(data):
        name, kind, _, size = RECORD.unpack_from(data, pos)
        if name.rstrip(b"\0") == b"RES" or kind == 6:
            return pos
        pos += RECORD.size + size
    raise ValueError("missing RES")


def parse_resources(data, offset):
    """Read count descriptors interleaved with unaligned payloads."""
    require(0 <= offset <= len(data) - RECORD.size, "missing record header")
    name, kind, index, count = RECORD.unpack_from(data, offset)
    require((name.rstrip(b"\0"), kind, index) == (b"RES", 6, 65535), "RES identity")
    pos = offset + RECORD.size
    require(0 < count <= (len(data) - pos) // ENTRY.size, "invalid count")
    rows, seen = [], set()
    for _ in range(count):
        require(pos + ENTRY.size <= len(data), "truncated file descriptor")
        raw, size = ENTRY.unpack_from(data, pos)
        label, sep, pad = raw.partition(b"\0")
        require(sep and not any(pad) and label.startswith(b"A:\\") and
                all(32 <= c < 127 for c in label), "invalid path field")
        require(label.lower() not in seen, "duplicate path")
        seen.add(label.lower())
        start = pos + ENTRY.size
        end = start + size
        require(size > 0 and end <= len(data), "invalid file size")
        rows.append({"path": label.decode("ascii"), "header_offset": pos,
                     "payload_offset": start, "size": size,
                     "sha256": sha256(data[start:end]).hexdigest()})
        pos = end
    return rows, pos


def classify(path, blob):
    directory, base = path.rsplit("\\", 1)
    if directory == r"A:\Resource\Font" and base.endswith(".bin"):
        family, _, language = base[:-4].partition("_")
        require(family in ("LE", "RT") and language, "font family")
        if family == "LE":
            require(blob[:4] == b"LELR" and WORD.unpack_from(blob, 8)[0] == len(blob)
                    and blob[36:].startswith(b"Unicode UCS-2\0"), "LE font header")
        return {"group": "font", "family": family, "label": language}
    if directory == r"A:\Resource\Jpeg" and base.endswith(".jpg"):
        from PIL import Image
        with Image.open(BytesIO(blob)) as image:
            image.load()
            require((image.format, image.size, image.mode) == ("JPEG", (720, 480), "RGB"),
                    "unexpected screen JPEG")
            return {"group": "jpeg", "width": image.width, "height": image.height,
                    "mode": image.mode}
    if directory == r"A:\Resource\Sound" and base.endswith(".wav"):
        with wave.open(BytesIO(blob), "rb") as audio:
            frames, nch = audio.getnframes(), audio.getnchannels()
            require(audio.getcomptype() == "NONE" and audio.getsampwidth() == 2 and
                    len(audio.readframes(frames)) == frames * nch * 2, "PCM16 data")
            return {"group": "wav", "channels": nch, "bits": 16,
                    "sample_rate_hz": audio.getframerate(), "frames": frames}
    if directory == r"A:\sound" and base.endswith("_Beep.bin"):
        require(len(blob) % 2 == 0, "odd beep length")
        return {"group": "beep", "mono_samples_s16be": len(blob) // 2}
    if path == r"A:\script\aes.sh" and blob.startswith(b"#!/bin/sh\n"):
        return {"group": "shell"}
    raise ValueError("unexpected resource")


def check_footer(data, end):
    import numpy as np
    padding = (-end) % 4
    check = end + padding
    require(len(data) == check + WORD.size and not any(data[end:check]), "unexpected trailer")
    word = WORD.unpack_from(data, check)[0]
    subtotal = int(np.frombuffer(data, dtype="<u4", count=check // 4).sum(dtype=np.uint64))
    require((subtotal + word) & 0xffffffff == 0, "decoded stream word sum")
    return {"zero_padding_bytes": padding, "word_offset": check, "word_le": hex(word),
            "preceding_u32le_sum_mod_2_32": hex(subtotal & 0xffffffff),
            "complete_u32le_sum_mod_2_32": 0}


def analyze(data):
    import check_res_reader
    digest = sha256(data).hexdigest()
    require(digest == check_res_reader.DECODED_SHA256, "expected K-3 III 2.20 decoded.bin")
    import check_res_beeps
    from k3iii_tuning_emulator import RTOS_OFFSET, RTOS_SIZE

    offset = locate_res(data)
    require(offset == check_res_reader.RES, "RES offset")
    rows, end = parse_resources(data, offset)
    footer = check_footer(data, end)
    body = offset + RECORD.size
    rtos = data[RTOS_OFFSET:RTOS_OFFSET + RTOS_SIZE]
    lower = rtos.lower()
    groups = {}
    for row in rows:
        start, size, path = row["payload_offset"], row["size"], row["path"]
        row.update(classify(path, data[start:start + size]))
        raw = path.encode("ascii")
        if raw in rtos:
            row["rtos_strings"] = "full_path"
        else:
            directory, _, name = raw.lower().rpartition(b"\\")
            # WAV paths use a drive-independent directory in the RTOS.
            folder = directory[2:] if row["group"] == "wav" else directory
            require(folder + b"\\" in lower and name in lower, "missing path components")
            row["rtos_strings"] = "separate_directory_and_name_case_insensitive"
        group = groups.setdefault(row["group"], {"files": 0, "bytes": 0})
        group["files"] += 1
        group["bytes"] += size
    labels = {f: {r["label"] for r in rows if r.get("family") == f} for f in ("LE", "RT")}
    require(labels["LE"] == labels["RT"] and len(labels["LE"]) == 6, "font pairs")
    payloads = sum(row["size"] for row in rows)
    require(body + len(rows) * ENTRY.size + payloads == end, "RES byte accounting")
    # The legacy extractor stopped after the first descriptor, inside RES.
    old = rows[0]["payload_offset"]
    rest = (len(rows) - 1) * ENTRY.size
    require(old + payloads + rest + footer["zero_padding_bytes"] + WORD.size == len(data),
            "old tail byte accounting")
    return {
        "model": "PENTAX K-3 Mark III 2.20", "decoded_sha256": digest,
        "decoded_bytes": len(data), "offsets": "Decoded bytes from zero, ends exclusive",
        "res": {"header_offset": offset, "kind": 6, "count_at_plus_12": len(rows),
                "descriptor_bytes_each": ENTRY.size, "body_offset": body, "body_end": end,
                "body_bytes": end - body, "body_sha256": sha256(data[body:end]).hexdigest()},
        "legacy_tail": {"offset": old, "bytes": len(data) - old, "payload_bytes": payloads,
                        "remaining_descriptor_bytes": rest, "footer_bytes": len(data) - end,
                        "unassigned_bytes": len(data) - old - payloads - rest - (len(data) - end)},
        "footer": footer, "groups": groups,
        "reader_replay": check_res_reader.replay(data, rows),
        "beep_replay": check_res_beeps.replay(data, rows), "files": rows,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("decoded", type=Path)
    parser.add_argument("--compare", type=Path, help="Require equality with the published report")
    args = parser.parse_args()
    try:
        report = analyze(args.decoded.read_bytes())
        if args.compare:
            require(report == json.loads(args.compare.read_text(encoding="utf-8")), "report mismatch")
            print("RES matches: 36 files, 4,839,829 payload bytes, 0 unassigned bytes")
        else:
            print(json.dumps(report, indent=2))
    except (OSError, ValueError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()

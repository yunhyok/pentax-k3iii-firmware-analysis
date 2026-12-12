"""Map BOOTPARA words that affect the RTOS-built 632-byte boot header."""
from hashlib import sha256
from struct import pack, unpack_from

from check_parameter_records import IMAGE, _arm, record, require


def verify(decoded: bytes) -> dict:
    require(sha256(decoded).hexdigest() == IMAGE, "decoded image SHA-256")
    boot = record(decoded, 0, b"BOOTPARA", 5, 72)
    dram = record(decoded, 0x58, b"DRAMPARA", 1, 556)
    drives = record(decoded, 0x466C004, b"FDRVPARA", 8, 36)
    baseline, _ = _arm(decoded, dram, drives)
    require(len(baseline) == 632 and baseline[:20] == boot[:20],
            "baseline BOOTPARA header prefix")

    changed_words = []
    for index in range(18):
        marker = 0x5A5A0000 | index
        probe = bytearray(decoded)
        source = 16 + index * 4
        probe[source:source + 4] = pack("<I", marker)
        header, _ = _arm(bytes(probe), dram, drives)
        expected = bytearray(baseline)
        if index < 5:
            expected[index * 4:index * 4 + 4] = pack("<I", marker)
            changed_words.append(index)
        require(header == expected, "BOOTPARA word projection")

    words = list(unpack_from("<18I", boot))
    return {
        "record_bytes": len(boot),
        "record_words": len(words),
        "header_bytes": len(baseline),
        "constructor_probe_cases": 18,
        "header_projected_word_indices_zero_based": changed_words,
        "header_projected_offsets": [hex(index * 4) for index in changed_words],
        "no_effect_on_constructor_word_indices_zero_based": list(range(5, 18)),
        "no_effect_on_constructor_input_range": ["0x14", "0x47"],
        "original_nonzero_words": [
            {"word_index": index, "offset": hex(index * 4), "value": hex(value)}
            for index, value in enumerate(words) if value
        ],
        "tail_nonzero_word_not_projected": {"word_index": 14, "offset": "0x38",
                                             "value": hex(words[14])},
        "scope": "Original RTOS record dispatch and boot-header constructor. Each of 18 BOOTPARA "
                 "words received an independent marker. This maps effects on the selected 632-byte "
                 "constructor output only; other consumers, Boot ROM semantics, field units, allocator "
                 "contents and the updater's separate size replacement remain outside this result.",
    }

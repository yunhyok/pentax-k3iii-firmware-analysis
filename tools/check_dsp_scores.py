"""Verify K-3 III ARM postprocessing on synthetic DSP output tensors.

This runs the original ARM math (including exponentials) and message wrappers.
It does not run the CEVA network or assign camera meanings to its outputs.
"""

from hashlib import sha256
from struct import unpack_from

import numpy as np

INIT_BIAS = 0x5302D188
POST = 0x5302CB38
FORWARD = 0x5302C5F0
QUEUE = 0x530EF074
SIZES = {0x62: 1, 0x63: 24, 0x64: 3136, 0x65: 3136}


def _require(condition, message):
    if not condition:
        raise ValueError(message)


def _load_weights(e):
    # Each of two tables points to six independent 14*14*64 signed vectors.
    weights = np.empty((2, 6, 12544), dtype=np.int64)
    bias = np.empty((2, 6), dtype=np.int64)
    for side, (table, offsets) in enumerate(((0x545258E8, 0x547B0FA0), (0x54525900, 0x547B0F94))):
        for i in range(6):
            address = e.r32(table + 4 * i)
            weights[side, i] = np.frombuffer(e.read(address, 0x6200), "<i2")
        bias[side] = np.frombuffer(e.read(offsets, 12), "<i2")
    return weights, bias


def _exercise(e, weights, bias, orientation, capture):
    obj, output = e.alloc(0x1900), e.alloc(0x200)
    work = e.alloc(0xF000)
    buffers = [e.alloc(56 * 64) for _ in range(2)]
    e.w32(obj + 0x20, e.alloc(0x100))
    e.w32(obj + 0x2C, work)
    e.w8(obj + 0x30, orientation)
    for i, addr in enumerate(buffers):
        e.w32(obj + 0x34 + i * 4, addr)

    # Fixed integer patterns also populate unused row tails. The reference
    # deliberately ignores those tails (14 of 16 and 56 of 64 elements).
    k = np.arange(64 * 14 * 16, dtype=np.int64)
    features = (((1234 * k + 10011 * k * k) % 321 - 160) *
                (1 if orientation == 1 else -1)).astype("<i2").reshape(64, 14, 16)
    k = np.arange(3 * 56 * 64, dtype=np.int64)
    planes = (((1234 * k + 13 * k * k) // 200) % 21 - 10).astype("<i2").reshape(3, 56, 64)
    e.u.mem_write(work + 0x2A00, features.tobytes())
    e.u.mem_write(work + 0x9A00, planes.tobytes())

    # Independent reconstruction: six separate binary normalizations, then
    # a different three-way normalization at each location in the two maps.
    logits = weights @ features[:, :, :14].ravel() + bias
    _require(np.max(np.abs(logits)) < 2**31, "synthetic logits outside signed 32 bits")
    exp = np.exp(logits / 262144.0)
    expected = exp[0] / exp.sum(axis=0)
    field = np.exp(planes[:, :, :56].astype(np.float64) / 4)
    maps = (field[1:] / field.sum(axis=0) * 100).astype("u1")
    if orientation == 6:
        maps = np.rot90(maps, axes=(1, 2))

    messages = {}

    def submit(em):
        key = em.reg("r2")
        _require(key in SIZES and key not in messages, "unexpected or duplicate output")
        messages[key] = em.read(em.reg("r3"), SIZES[key])
        return 0

    e.stubs[QUEUE] = submit
    e.call(POST, obj, output, limit=8000000)
    e.call(FORWARD, obj, output, limit=100000)
    _require(not e.asserts and not e.bad_access, "postprocessing replay")
    _require(list(messages) == [0x64, 0x65, 0x62, 0x63], "output message order")
    for offset in (0x28, 0x58):
        actual = np.frombuffer(e.read(output + offset, 48), "<f8")
        _require(np.allclose(actual, expected, atol=1e-12, rtol=0), "score mismatch")
    _require(messages[0x63] == expected.astype("<f4").tobytes(), "float32 transfer")
    for i, addr in enumerate(buffers):
        _require(e.r32(output + 0x88 + i*4) == addr, "output pointer order")
        padded = np.frombuffer(e.read(addr, 56 * 64), "u1").reshape(56, 64)
        _require(np.array_equal(padded[:, :56], maps[i]) and not np.any(padded[:, 56:]),
                 "output map stride")
        _require(messages[0x64 + i] == maps[i].tobytes(), "packed output map")
    if capture is not None and orientation == 1:
        capture.extend(e.read(addr, 56*64) for addr in buffers)
    return {"orientation": orientation, "scores_matched": 6, "map_bytes_matched": 6272,
            "message_sha256": {hex(key): sha256(data).hexdigest()
                               for key, data in messages.items() if key != 0x62}}


def verify(decoded: bytes, *, capture=None) -> dict:
    """Check both the arithmetic and data passed to the modelled queue."""
    import k3iii_tuning_emulator as fw

    rtos = decoded[fw.RTOS_OFFSET:fw.RTOS_OFFSET + fw.RTOS_SIZE]
    _require(sha256(rtos).hexdigest() == fw.RTOS_SHA256, "expected K-3 III 2.20 RTOS")
    e = fw.Emulator(rtos)
    e.call(INIT_BIAS, limit=1000)
    weights, bias = _load_weights(e)
    factory = e.alloc(16)
    e.w32(factory, e.alloc(32))
    # Leave the separate decision byte (key 0x62) out of the numerical check.
    e.stubs.update({0x52EAACF4: factory, 0x5312C15C: 0})
    cases = [_exercise(e, weights, bias, orientation, capture) for orientation in (1, 6)]
    return {
        "bias_init": hex(INIT_BIAS), "postprocess": hex(POST),
        "forward": hex(FORWARD), "queue_stub": hex(QUEUE),
        "score_input": {"offset": "0x2a00", "shape_chw": [64, 14, 14], "row_i16": 16},
        "score_output": {"binary_pairs": 6, "weight_bytes": 301056, "divisor": 262144,
                         "message": "0x63", "float32_bytes": 24},
        "map_input": {"offset": "0x9a00", "shape_chw": [3, 56, 56], "row_i16": 64},
        "map_output": {"divisor": 4, "softmax_channels": [1, 2], "scale": 100,
                       "messages": ["0x64", "0x65"], "bytes_each": 3136,
                       "config_pointers": ["0x88", "0x8c"], "buffer_stride": 64},
        "synthetic_cases": cases,
        "scope": "Original ARM postprocessing and output packing on synthetic tensors. "
                 "Queue, service lookup, allocation and the separate 0x62 decision are "
                 "modelled. No CEVA execution, class labels or AF effects verified.",
    }


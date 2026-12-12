"""Match three K-3 III RTOS vision samples to requests and DSP descriptors.

Only ARM instructions are emulated. The service is modelled as ready. Files,
allocators, cache maintenance, logging and the DSP transport are stand-ins.
No CEVA instructions, camera I/O or image processing run in this check.
"""

from hashlib import sha256
from struct import unpack_from


DISPATCH = 0x5259CF3C
ADD = 0x5319BDCC
SUBMIT = 0x5319BC58
SEND = 0x5319B7B4
WAIT = 0x5319BAD0
DSP_BASE = 0x52100000
DSP_OFFSET = 0x186996C
DSP_SHA256 = "961913b5f80bce8f825b9745228a24dec72709ad4514d55b3708629427790298"

# sample, ARM entry, call site, DSP-relative descriptor, name, planes, output label
CASES = (
    (1, 0x5319C6E4, 0x5319C894, 0x215CAC, "CEVA_CV_RGB2YUV", 3, "YUV"),
    (2, 0x5319CA7C, 0x5319CBB8, 0x216914, "CEVA_CV_filter2D", 1, "R"),
    (3, 0x5319CEB4, 0x5319CFEC, 0x200970, "user_sample_bin", 1, "Y"),
)


def _require(condition, message):
    if not condition:
        raise ValueError(message)


def _sample(emu, args, dsp, case):
    number, entry, site, descriptor, name, planes, suffix = case
    kernel, label, target = unpack_from("<I40sI", dsp, descriptor)
    _require(label == name.encode("ascii").ljust(40, b"\0"), "DSP descriptor name")
    _require(DSP_BASE <= target < DSP_BASE + len(dsp), "DSP descriptor target")
    calls, operations, files, parameters, entries = [], [], [], [], []
    # A synthetic reply to init assigns a nonzero sequence handle. Check that
    # subsequent operations actually carry the same handle back to transport.
    handle = 0x70 + number

    def file_io(e):
        path = e.read(e.reg("r1"), 32).split(b"\0")[0].decode("ascii")
        files.append((e.reg("pc"), path, e.reg("r2"), e.reg("r0")))
        return 1

    def send(e):
        header = e.r32(e.reg("sp"))
        op, p, size = unpack_from("<III", e.read(header + 8, 12))
        _require(op <= 6 and size == (0, 20, 16, 12, 4, 268, 4)[op], "request type/size")
        operations.append(op)
        if op:
            _require(e.r32(p) == handle, "sequence handle")
        if op == 1:
            _require(e.r32(p + 8) == kernel, "request ID differs from descriptor")
        elif op == 2:
            _require(e.r32(p + 8) == len(parameters), "parameter order")
            parameters.append(e.r32(p + 12))
        elif op == 5:
            _require(len(files) == 1, "missing input")
            for start, count in ((4, 0x84), (0x88, 0x108)):
                _require(e.r32(p + count) == planes, "plane count")
                first = e.r32(p + start)
                for i in range(planes):
                    row = e.read(p + start + 16 * i, 16)
                    _require(unpack_from("<I4H", row) ==
                             (first + 640 * 480 * i, 640, 480, 640, 1), "VGA layout")
            _require(e.r32(p + 4) == files[0][3], "input buffer")
            outputs.append(e.r32(p + 0x88))
        return 0

    def reply(e):
        e.w32(e.reg("r3") + 12, 0)
        e.w32(e.reg("r3") + 16, handle)
        return 0

    outputs = []
    emu.stubs.update({0x5319B628: file_io, 0x5319B558: file_io, SEND: send, WAIT: reply})
    emu.watch[entry] = lambda e: entries.append(e.reg("pc"))
    emu.watch[ADD] = lambda e: calls.append((e.reg("lr") - 4, e.reg("r2")))
    emu.w8(args + 16, ord("0") + number)
    status = emu.call(DISPATCH, 2, args, limit=100000)
    _require(not status and not emu.asserts and not emu.bad_access, "ARM status")
    _require(entries == [entry] and calls == [(site, kernel)], "ARM sample/ID mismatch")
    middle = {1: [], 2: [2] * 6 + [3], 3: [2]}[number]
    _require(operations == [0, 1] + middle + [4, 5, 6], "sequence operations")
    nbytes = 640 * 480 * planes
    _require(len(files) == 2 and len(outputs) == 1 and
             files[0][:3] == (0x5319B628, r"C:\IN_VGA.RGB", nbytes) and
             files[1] == (0x5319B558, r"C:\OUT_VGA." + suffix, nbytes, outputs[0]),
             "file labels, lengths or output buffer")

    result = {"sample": number, "entry": hex(entry), "add_call": hex(site),
              "request_id": hex(kernel), "descriptor_offset": hex(descriptor),
              "descriptor_name": name, "target_word": hex(target),
              "operations": operations, "planes_each_way": planes,
              "bytes_each_way": nbytes, "output_suffix": suffix}
    if number == 2:
        _require(parameters == [13, 13, 13, 5, 16, 0x54564008], "filter parameters")
        weights = unpack_from("<169h", emu.read(parameters[-1], 338))
        _require(sum(weights) == 32 and weights[84] == 4 and
                 sum(x != 0 for x in weights) == 29, "filter table")
        result["filter_table"] = {"address": hex(parameters[-1]), "shape": [13, 13],
                                  "interpretation": "signed 16-bit little-endian",
                                  "nonzero": 29, "center": 4, "sum": 32}
    return result


def verify(decoded: bytes) -> dict:
    """Replay the ARM sample dispatcher through the outgoing message boundary."""
    import k3iii_tuning_emulator as fw

    rtos = decoded[fw.RTOS_OFFSET:fw.RTOS_OFFSET + fw.RTOS_SIZE]
    dsp = decoded[DSP_OFFSET:DSP_OFFSET + 0x400000]
    _require(sha256(rtos).hexdigest() == fw.RTOS_SHA256 and
             sha256(dsp).hexdigest() == DSP_SHA256, "expected K-3 Mark III 2.20 RTOS and DSP")

    e = fw.Emulator(rtos)
    factory, service, args = e.alloc(0x100), e.alloc(0x100), e.alloc(0x40)
    e.w32(factory + 4, service)
    e.w32(args + 4, args + 16)
    e.stubs.update({
        0x5319B0A0: factory, 0x5319C524: 6, 0x52F50F6C: factory,
        0x530DD678: factory, 0x530FCED4: 0, 0x530DD6E0: 0,
        fw.POOL_ALLOC: lambda em: em.alloc(em.reg("r1")),
        0x5319B454: lambda em: em.alloc(0x110), 0x5319B4E0: 0,
        0x53100D84: factory, 0x53100E00: 0,
    })
    rows = [_sample(e, args, dsp, case) for case in CASES]

    # A selector beyond the three samples must not send a request.
    forbidden = []
    for address in (ADD, SUBMIT, SEND, WAIT, 0x5319B628, 0x5319B558):
        e.watch[address] = lambda em: forbidden.append(em.reg("pc"))
    e.w8(args + 16, ord("4"))
    status = e.call(DISPATCH, 2, args, limit=100000)
    _require(not status and not forbidden and not e.asserts and not e.bad_access, "control")
    return {"dispatcher": hex(DISPATCH), "add_kernel": hex(ADD), "submit": hex(SUBMIT),
            "transport_stub": hex(SEND), "add_id_offset": 8, "add_bytes": 20,
            "execute_bytes": 268, "plane_shape_wh": [640, 480], "samples": rows,
            "selector_4_requests": 0,
            "scope": "Original ARM test paths and request assembly. Synthetic ready service, "
                     "allocation, cache, files, logs and DSP replies. No CEVA execution, "
                     "pixel results or normal shooting path verified."}


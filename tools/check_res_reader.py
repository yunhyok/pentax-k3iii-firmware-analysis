"""Replay the K-3 III 2.20 RES count and record walk inside an ARM emulator.

Only the original dispatch and RAM traversal run. The directory, allocator,
logging and file output services are modeled. No resource is written to disk.
"""

from hashlib import sha256

DECODED_SHA256 = "7ff301d585ef7adcd620a15575faa39b4227cc5a27eaa8d754efe50f667a30f9"
RES = 0x466C038
SWITCH = 0x52FF2A24
READER = 0x52FF272C
AFTER_READER = 0x52FF2ABC
COPY_CALL = 0x52FF28BC
SINK = 0x52FF8874


def require(condition, label):
    if not condition:
        raise ValueError(label)


def replay(decoded: bytes, rows: list[dict]) -> dict:
    """Cross-check the parsed rows against original ARM dispatch and copy calls."""
    require(sha256(decoded).hexdigest() == DECODED_SHA256, "expected decoded K-3 III 2.20")
    require(len(rows) == 36, "expected 36 RES files")
    import k3iii_tuning_emulator as fw

    rtos = decoded[fw.RTOS_OFFSET:fw.RTOS_OFFSET + fw.RTOS_SIZE]
    require(sha256(rtos).hexdigest() == fw.RTOS_SHA256, "RTOS mismatch")
    e = fw.Emulator(rtos)
    region = decoded[RES:]
    base = e.alloc(len(region))
    e.u.mem_write(base, region)
    obj, allocator, vtable, fs = (e.alloc(0x80) for _ in range(4))
    e.w32(obj + 4, allocator)
    e.w32(obj + 12, fs)
    e.w32(allocator, vtable)
    # Synthetic virtual methods occupy distinct mapped sentinel addresses.
    e.w32(vtable + 8, fw.STOP + 4)
    e.w32(vtable + 12, fw.STOP + 8)
    e.stubs.update({0x52FF2364: 1, 0x52FF6410: 1, 0x530FCED4: 0, fw.STOP + 8: 0})

    def start(em):
        # Re-enter the record switch with just the RES suffix in emulated RAM.
        for reg, value in ((4, len(region)), (5, base), (6, obj)):
            em.u.reg_write(getattr(em._reg, f"UC_ARM_REG_R{reg}"), value)

    def allocate(em):
        size = em.reg("r1")
        require(em.reg("r0") == allocator and 0 < size <= len(region), "allocation")
        return em.alloc(size)

    e.watch[SWITCH] = start
    e.stubs[fw.STOP + 4] = allocate
    e.watch[AFTER_READER] = lambda em: em.u.reg_write(em._reg.UC_ARM_REG_PC, fw.STOP)

    def run(count):
        seen, copies, calls, ends = [], [], [], []

        def enter(em):
            calls.append((em.reg("r0"), em.reg("r1"), em.reg("r2")))

        def copy(em):
            copies.append((em.reg("r0"), em.reg("r1") - base + RES, em.reg("r2")))

        def sink(em):
            i = len(seen)
            require(i < count and len(copies) == i + 1, "unexpected copy or sink")
            row = rows[i]
            path, buf, size = (em.reg(f"r{n}") for n in (1, 2, 3))
            require(em.reg("r0") == fs and path - base + RES == row["header_offset"], "header")
            require(em.read(path, 32).split(b"\0", 1)[0] == row["path"].encode("ascii"), "path")
            require(size == row["size"] and copies[i] == (buf, row["payload_offset"], size), "payload")
            require(sha256(em.read(buf, size)).hexdigest() == row["sha256"], "RAM copy hash")
            seen.append(size)
            return 1

        e.watch[READER] = enter
        e.watch[COPY_CALL] = copy
        e.watch[0x52FF2964] = lambda em: ends.append(em.reg("r4") - base + RES)
        e.stubs[SINK] = sink
        result = e.call(SWITCH, limit=8_000_000)
        require(result == 1 and not e.asserts and not e.bad_access, "reader status")
        require(calls == [(obj, count, base + 16)], "kind-6 reader arguments")
        require(len(seen) == len(copies) == count, "record count")
        require(ends == [rows[count-1]["payload_offset"] + rows[count-1]["size"]], "end cursor")
        return {"count": count, "matched_files": len(seen), "matched_bytes": sum(seen),
                "next_offset": hex(ends[0])}

    full = run(len(rows))
    # Hold the payload bytes fixed, reducing the count in emulator memory only.
    e.w32(base + 12, 1)
    control = run(1)
    return {"switch": hex(SWITCH), "reader": hex(READER), "sink_stub": hex(SINK),
            "original": full, "one_entry_control": control,
            "scope": "Original dispatch, record walk and RAM copies. Synthetic services. No physical I/O."}

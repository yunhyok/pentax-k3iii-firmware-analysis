"""K-3 III 2.20 beep loader replay for the decoded RES inventory.

Run the original ARM read wrapper, byte swaps and stereo expansion. Supply
in-memory allocation and file services. No audio device or playback rate is
modelled. The WAV comparison uses aligned frames, without fitting or resampling.
"""
from hashlib import sha256
from io import BytesIO
import wave

import numpy as np

import k3iii_tuning_emulator as fw


LOADER = 0x52F1A084
READ_FILE = 0x52FF6FA4
BEEP_PATHS = (r"A:\sound\AF_Beep.bin", r"A:\sound\STS_Beep.bin", r"A:\sound\STF_Beep.bin")
WAV_PATHS = (r"A:\Resource\Sound\InFocus.wav", r"A:\Resource\Sound\MirrorUp.wav")


def _compare_wav(raw, mono):
    with wave.open(BytesIO(raw), "rb") as wav:
        if (wav.getnchannels(), wav.getsampwidth(), wav.getframerate()) != (2, 2, 48000):
            raise ValueError("unexpected WAV format")
        count = wav.getnframes()
        samples = np.frombuffer(wav.readframes(count), "<i2").reshape(count, 2)
    if not 0 < count <= len(mono):
        raise ValueError("WAV length outside AF sample range")
    # mono is int32, so opposite-sign sample differences cannot overflow.
    diff = np.abs(samples - mono[:count, None])
    return {"frames_compared": count, "max_abs_lsb": diff.max(axis=0).tolist()}


def replay(decoded: bytes, rows: list[dict]) -> dict:
    rtos = decoded[fw.RTOS_OFFSET:fw.RTOS_OFFSET + fw.RTOS_SIZE]
    if sha256(rtos).hexdigest() != fw.RTOS_SHA256:
        raise ValueError("expected K-3 III 2.20 RTOS")
    files = {}
    for row in rows:
        path = row["path"]
        if path not in BEEP_PATHS + WAV_PATHS:
            continue
        start, size = row["payload_offset"], row["size"]
        data = decoded[start:start + size]
        if (path in files or start < 0 or len(data) != size or
                sha256(data).hexdigest() != row["sha256"]):
            raise ValueError("invalid or duplicate audio record")
        files[path] = data
    if set(files) != set(BEEP_PATHS + WAV_PATHS):
        raise ValueError("incomplete beep comparison data")

    em = fw.Emulator(rtos)
    service, memory, table, obj = (em.alloc(64) for _ in range(4))
    em.w32(memory, table)
    allocator = fw.STOP + 0x100
    em.w32(table + 8, allocator)
    em.stubs[0x530EF264] = memory
    em.stubs[allocator] = lambda e: e.alloc(e.reg("r1"))
    em.stubs[0x52FEE52C] = service
    em.w32(service + 4, service)
    calls = []

    def read(e):
        path = e.read(e.reg("r1"), 48).split(b"\0", 1)[0].decode("ascii")
        if path not in BEEP_PATHS or len(files[path]) != e.reg("r3"):
            raise ValueError("unexpected beep path or read length")
        calls.append(path)
        e.u.mem_write(e.reg("r2"), files[path])
        return 1

    em.stubs[READ_FILE] = read
    em.call(LOADER, obj, limit=3_000_000)
    if em.asserts or em.bad_access or tuple(calls) != BEEP_PATHS:
        raise ValueError("beep loader replay")

    outputs, comparisons = [], {}
    pulse = None
    for path, offset in zip(calls, (0, 8, 12)):
        mono = np.frombuffer(files[path], ">i2").astype(np.int32)
        stereo = em.read(em.r32(obj + offset), 4 * len(mono))
        expected = np.repeat(mono, 2).astype("<i2").tobytes()
        if stereo != expected or not np.all(mono.reshape(-1, 6) == mono[::6, None]):
            raise ValueError("beep channel or six-sample group mismatch")
        out = {"path": path, "frames": len(mono), "six_sample_groups": len(mono) // 6,
               "stereo_sha256": sha256(stereo).hexdigest()}
        if path == BEEP_PATHS[0]:
            if np.count_nonzero(mono[1440:2880]):
                raise ValueError("AF middle interval")
            for ref, frames, peaks in zip(WAV_PATHS, (4320, 1441), ([10, 10], [11, 14])):
                result = _compare_wav(files[ref], mono)
                if result["frames_compared"] != frames or result["max_abs_lsb"] != peaks:
                    raise ValueError("AF and WAV comparison")
                comparisons[ref] = result
        else:
            # Include short internal zero crossings within each pulse.
            active = np.flatnonzero(mono)
            runs = np.split(active, np.nonzero(np.diff(active) > 96)[0] + 1)
            if len(runs) != (2 if offset == 8 else 4):
                raise ValueError("unexpected timer pulse count")
            out["pulse_start_frames"] = [int(run[0]) for run in runs]
            for run in runs:
                segment = mono[run[0]:run[-1]+1]
                if pulse is None:
                    pulse = segment
                if len(segment) != 2352 or not np.array_equal(segment, pulse):
                    raise ValueError("timer pulses differ")
        outputs.append(out)
    return {"loader": hex(LOADER), "file_service": hex(READ_FILE), "outputs": outputs,
            "matched_stereo_frames": sum(o["frames"] for o in outputs),
            "af_wav_comparison": comparisons, "identical_timer_pulse_frames": 2352,
            "scope": "Synthetic allocation and file reads. No device playback or BIN sample rate tested."}

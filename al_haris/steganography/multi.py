from __future__ import annotations

import base64
import struct
import wave
from pathlib import Path

TEXT_MARKER = "\u2063ALH1"
_TEXT_BITS = ("\u200b", "\u200c")
_BIN_HEADER = struct.Struct(">4sI")
_BIN_MAGIC = b"ALH1"


def text_embed(carrier: str, payload: bytes | str) -> str:
    if isinstance(payload, str):
        payload = payload.encode("utf-8")
    encoded = base64.urlsafe_b64encode(payload)
    bits = "".join(_TEXT_BITS[(b >> bit) & 1] for b in encoded for bit in range(7, -1, -1))
    return carrier + TEXT_MARKER + bits


def text_extract(value: str) -> bytes:
    if TEXT_MARKER not in value:
        raise ValueError("لم يتم العثور على رسالة Al-Haris مخفية داخل النص")
    bits = value.split(TEXT_MARKER, 1)[1]
    if len(bits) % 8 or any(ch not in _TEXT_BITS for ch in bits):
        raise ValueError("البيانات المخفية داخل النص ناقصة أو تالفة")
    raw = bytes(sum((_TEXT_BITS.index(bits[i+j]) << (7-j) for j in range(8)), 0) for i in range(0, len(bits), 8))
    try:
        return base64.urlsafe_b64decode(raw)
    except Exception as exc:
        raise ValueError("تعذر فك ترميز البيانات المخفية داخل النص") from exc


def _capacity_bytes(sample_count: int) -> int:
    return max(0, sample_count // 8 - _BIN_HEADER.size)


def wav_capacity(path: str | Path) -> int:
    with wave.open(str(path), "rb") as w:
        if w.getsampwidth() != 2 or w.getcomptype() != "NONE":
            raise ValueError("يدعم Al-Haris ملفات WAV بصيغة PCM 16-bit فقط")
        return _capacity_bytes(w.getnframes() * w.getnchannels())


def wav_embed(input_path: str | Path, output_path: str | Path, payload: bytes) -> int:
    with wave.open(str(input_path), "rb") as src:
        params, frames = src.getparams(), bytearray(src.readframes(src.getnframes()))
    if params.sampwidth != 2 or params.comptype != "NONE":
        raise ValueError("يدعم Al-Haris ملفات WAV بصيغة PCM 16-bit فقط")
    raw = _BIN_HEADER.pack(_BIN_MAGIC, len(payload)) + payload
    if len(raw) * 8 > len(frames) // 2:
        raise ValueError(f"سعة WAV غير كافية؛ المتاح {wav_capacity(input_path)} بايت")
    samples = memoryview(frames).cast("h")
    bits = [(byte >> bit) & 1 for byte in raw for bit in range(7, -1, -1)]
    for i, bit in enumerate(bits): samples[i] = (samples[i] & ~1) | bit
    with wave.open(str(output_path), "wb") as dst:
        dst.setparams(params); dst.writeframes(frames)
    return len(payload)


def wav_extract(path: str | Path) -> bytes:
    with wave.open(str(path), "rb") as src:
        if src.getsampwidth() != 2: raise ValueError("صيغة WAV غير مدعومة")
        samples = memoryview(bytearray(src.readframes(src.getnframes()))).cast("h")
    head = bytes(sum(((samples[i+j] & 1) << (7-j) for j in range(8)), 0) for i in range(0, _BIN_HEADER.size * 8, 8))
    magic, length = _BIN_HEADER.unpack(head)
    if magic != _BIN_MAGIC or length > len(samples) // 8: raise ValueError("لا توجد بيانات Al-Haris داخل WAV")
    return bytes(sum(((samples[_BIN_HEADER.size*8+i+j] & 1) << (7-j) for j in range(8)), 0) for i in range(0, length*8, 8))


def _video_frames(path):
    import cv2
    cap = cv2.VideoCapture(str(path))
    if not cap.isOpened(): raise ValueError("تعذر فتح ملف الفيديو")
    fps = cap.get(cv2.CAP_PROP_FPS) or 25.0; width = int(cap.get(cv2.CAP_PROP_FRAME_WIDTH)); height = int(cap.get(cv2.CAP_PROP_FRAME_HEIGHT))
    frames=[]
    while True:
        ok, frame = cap.read()
        if not ok: break
        frames.append(frame)
    cap.release()
    if not frames: raise ValueError("الفيديو لا يحتوي على إطارات")
    return fps, width, height, frames


def video_capacity(path: str | Path) -> int:
    _, _, _, frames = _video_frames(path)
    return max(0, sum(f.size for f in frames) // 8 - _BIN_HEADER.size)


def video_embed(input_path: str | Path, output_path: str | Path, payload: bytes) -> int:
    import cv2
    fps, width, height, frames = _video_frames(input_path)
    raw = _BIN_HEADER.pack(_BIN_MAGIC, len(payload)) + payload
    flat = [channel for frame in frames for channel in frame.reshape(-1)]
    if len(raw)*8 > len(flat): raise ValueError(f"سعة الفيديو غير كافية؛ المتاح {video_capacity(input_path)} بايت")
    bits = [(byte >> bit) & 1 for byte in raw for bit in range(7,-1,-1)]
    for i, bit in enumerate(bits): flat[i] = (flat[i] & 0xFE) | bit
    pos=0
    for frame in frames:
        size=frame.size; frame[:] = __import__('numpy').array(flat[pos:pos+size], dtype=frame.dtype).reshape(frame.shape); pos += size
    writer=cv2.VideoWriter(str(output_path), cv2.VideoWriter_fourcc(*"FFV1"), fps, (width,height))
    if not writer.isOpened(): raise ValueError("تعذر إنشاء فيديو AVI بترميز FFV1 غير الفقدي")
    for frame in frames: writer.write(frame)
    writer.release(); return len(payload)


def video_extract(path: str | Path) -> bytes:
    _, _, _, frames = _video_frames(path)
    flat = [channel for frame in frames for channel in frame.reshape(-1)]
    head = bytes(sum(((flat[i+j]&1)<<(7-j) for j in range(8)),0) for i in range(0,_BIN_HEADER.size*8,8))
    magic,length=_BIN_HEADER.unpack(head)
    if magic != _BIN_MAGIC or length > len(flat)//8: raise ValueError("لا توجد بيانات Al-Haris داخل الفيديو")
    return bytes(sum(((flat[_BIN_HEADER.size*8+i+j]&1)<<(7-j) for j in range(8)),0) for i in range(0,length*8,8))

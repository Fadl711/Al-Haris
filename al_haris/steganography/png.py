from __future__ import annotations

import struct
from pathlib import Path
from PIL import Image

MAGIC = b"ALHPNG1"
_HEADER = struct.Struct(">7sI")


def capacity(path: str | Path) -> int:
    with Image.open(path) as image:
        rgb = image.convert("RGB")
        return max(0, (rgb.width * rgb.height * 3 // 8) - _HEADER.size)


def embed(input_path: str | Path, output_path: str | Path, payload: bytes) -> int:
    image = Image.open(input_path).convert("RGB")
    raw = _HEADER.pack(MAGIC, len(payload)) + payload
    needed = len(raw) * 8
    if needed > image.width * image.height * 3:
        raise ValueError(f"السعة غير كافية: المطلوب {len(payload)} بايت، والمتاح {capacity(input_path)} بايت")
    raw_bytes = bytearray(image.tobytes())
    bits = [(byte >> bit) & 1 for byte in raw for bit in range(7, -1, -1)]
    for i, bit in enumerate(bits):
        raw_bytes[i] = (raw_bytes[i] & 0xFE) | bit
    result = Image.frombytes("RGB", image.size, bytes(raw_bytes))
    result.save(output_path, format="PNG")
    return len(payload)


def extract(path: str | Path) -> bytes:
    image = Image.open(path).convert("RGB")
    flat = image.tobytes()
    raw = bytes(sum(((flat[i+j] & 1) << (7-j) for j in range(8)), 0) for i in range(0, _HEADER.size * 8, 8))
    magic, length = _HEADER.unpack(raw)
    if magic != MAGIC or length > (len(flat) // 8):
        raise ValueError("لم يتم العثور على بيانات Al-Haris داخل صورة PNG")
    bits = flat[_HEADER.size * 8:(_HEADER.size + length) * 8]
    return bytes(sum(((bits[i+j] & 1) << (7-j) for j in range(8)), 0) for i in range(0, len(bits), 8))


from __future__ import annotations

import json
import struct
from dataclasses import dataclass

MAGIC = b"ALHR"
VERSION = 1
_HEADER = struct.Struct(">4sBI")
_MAX_META = 1 * 1024 * 1024
_MAX_PAYLOAD = 512 * 1024 * 1024


class ContainerError(ValueError):
    pass


@dataclass(frozen=True)
class Container:
    metadata: dict
    payload: bytes


def pack(payload: bytes, metadata: dict) -> bytes:
    if not isinstance(payload, bytes):
        raise TypeError("payload must be bytes")
    meta = dict(metadata)
    meta.setdefault("format", "Al-Haris")
    meta.setdefault("version", VERSION)
    raw_meta = json.dumps(meta, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode("utf-8")
    if len(raw_meta) > _MAX_META or len(payload) > _MAX_PAYLOAD:
        raise ContainerError("حجم الحاوية يتجاوز الحد المدعوم")
    return _HEADER.pack(MAGIC, VERSION, len(raw_meta)) + raw_meta + payload


def unpack(data: bytes) -> Container:
    if len(data) < _HEADER.size:
        raise ContainerError("الحاوية ناقصة")
    magic, version, meta_len = _HEADER.unpack(data[:_HEADER.size])
    if magic != MAGIC:
        raise ContainerError("الملف ليس حاوية Al-Haris")
    if version != VERSION:
        raise ContainerError(f"إصدار الحاوية غير مدعوم: {version}")
    if meta_len > _MAX_META:
        raise ContainerError("بيانات وصفية غير صالحة")
    end = _HEADER.size + meta_len
    if len(data) <= end:
        raise ContainerError("لا توجد بيانات مشفرة داخل الحاوية")
    try:
        metadata = json.loads(data[_HEADER.size:end].decode("utf-8"))
    except Exception as exc:
        raise ContainerError("البيانات الوصفية تالفة") from exc
    if not isinstance(metadata, dict) or metadata.get("version") != VERSION:
        raise ContainerError("بيانات وصفية غير مدعومة")
    payload = data[end:]
    if len(payload) > _MAX_PAYLOAD:
        raise ContainerError("البيانات المشفرة كبيرة جدًا")
    return Container(metadata, payload)

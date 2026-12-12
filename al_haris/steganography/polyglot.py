from __future__ import annotations

import io
import os
import struct
import zlib
from pathlib import Path
from al_haris.crypto.service import encrypt, decrypt, DecryptionError
from al_haris.files.service import read_source

POLYGLOT_MAGIC = b"ALH_POLYGLOT_v1\x00"
PNG_MAGIC = b"\x89PNG\r\n\x1a\n"


def create_encrypted_polyglot(
    cover_png_path: str | Path,
    secret_path: str | Path,
    output_png_path: str | Path,
    recipient_public_key,
    *,
    sender_private_key=None,
    sender_name: str | None = None,
    password: str | None = None
) -> dict:
    """
    إنشاء صورة مهجنة (Polyglot PNG):
    الصورة الناتجة تفتح بصرياً كصورة سليمة وطبيعية 100% في كافة عوارض الصور،
    بينما تحمل بداخلها بيانات أو ملفات مشفرة بالمفتاح العام للمستلم عبر RSA-OAEP + AES-256-GCM.
    لا يمكن لأي شخص استخراج أو فك تشفير المحتوى إلا بواسطة المفتاح الخاص للمستلم الشرعي!
    """
    cover = Path(cover_png_path).expanduser().resolve()
    secret = Path(secret_path).expanduser().resolve()
    out = Path(output_png_path).expanduser().resolve()

    if not cover.is_file():
        raise FileNotFoundError(f"صورة الغطاء غير موجودة: {cover}")
    if not secret.exists():
        raise FileNotFoundError(f"الملف السري غير موجود: {secret}")

    cover_bytes = cover.read_bytes()
    if not cover_bytes.startswith(PNG_MAGIC):
        raise ValueError("ملف الغطاء يجب أن يكون صورة بصيغة PNG صالحة")

    # 1. قراءة المحتوى السري وتشفيره بالمفتاح العام
    secret_data, kind, orig_name = read_source(secret)
    encrypted_container = encrypt(
        secret_data,
        recipient_public_key,
        sender_private_key=sender_private_key,
        sender_name=sender_name,
        password=password,
        content_type=kind,
        filename=orig_name,
        extra={"polyglot_cover": cover.name}
    )

    # 2. تحديد نهاية بنية PNG (موضع IEND chunk)
    iend_pos = cover_bytes.rfind(b"IEND")
    if iend_pos == -1:
        iend_end = len(cover_bytes)
    else:
        iend_end = iend_pos + 8  # 4 bytes 'IEND' + 4 bytes CRC

    clean_png = cover_bytes[:iend_end]

    # 3. دمج الحاوية المشفرة بعد قطاع IEND مع وسم الحماية ALH_POLYGLOT
    # الترويسة: MAGIC (17b) + Container Length (4b) + Container Bytes
    payload_block = POLYGLOT_MAGIC + struct.pack(">I", len(encrypted_container)) + encrypted_container

    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(clean_png + payload_block)

    return {
        "status": "success",
        "output_path": str(out),
        "cover_name": cover.name,
        "original_secret_name": orig_name,
        "encrypted_bytes": len(encrypted_container),
        "total_image_size": out.stat().st_size
    }


def extract_and_decrypt_polyglot(
    polyglot_png_path: str | Path,
    output_dir: str | Path,
    recipient_private_key,
    *,
    password: str | None = None,
    sender_public_key=None
) -> tuple[Path, dict]:
    """
    استخراج وفك تشفير المحتوى السري من الصورة المهجنة بواسطة المفتاح الخاص للمستلم.
    Zero-Trust: ترفض تماماً فك التشفير إذا لم يتطابق المفتاح الخاص.
    """
    img_path = Path(polyglot_png_path).expanduser().resolve()
    out_dir = Path(output_dir).expanduser().resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    if not img_path.is_file():
        raise FileNotFoundError(f"ملف الصورة غير موجود: {img_path}")

    img_data = img_path.read_bytes()
    marker_pos = img_data.rfind(POLYGLOT_MAGIC)
    if marker_pos == -1:
        raise DecryptionError("هذه الصورة لا تحتوي على حاوية مشفرة معتمدة من منظومة حِصن")

    header_pos = marker_pos + len(POLYGLOT_MAGIC)
    container_len_bytes = img_data[header_pos:header_pos+4]
    if len(container_len_bytes) < 4:
        raise DecryptionError("بيانات الحاوية المخفية تالفة أو غير مكتملة")

    container_len = struct.unpack(">I", container_len_bytes)[0]
    container_bytes = img_data[header_pos+4:header_pos+4+container_len]

    if len(container_bytes) != container_len:
        raise DecryptionError("حجم الحاوية المشفرة المستخرجة غير مكتمل")

    # فك التشفير الصارم عبر المفتاح الخاص للمستلم
    plain_bytes, meta = decrypt(
        container_bytes,
        recipient_private_key,
        password=password,
        sender_public_key=sender_public_key
    )

    orig_name = meta.get("filename") or "extracted_secret.bin"
    out_file = out_dir / orig_name
    out_file.write_bytes(plain_bytes)

    return out_file, meta

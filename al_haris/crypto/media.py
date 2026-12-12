from __future__ import annotations

import base64
import json
import os
import struct
from pathlib import Path
from typing import Callable

from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from al_haris.crypto.keys import fingerprint


class MediaDecryptionError(ValueError):
    """خطأ في فك تشفير الوسائط والفيديو"""
    pass


MAGIC_MEDIA_HEADER = b"ALH_MEDIA_v1\x00"
CHUNK_SIZE = 2 * 1024 * 1024  # 2 MB chunks for memory-efficient streaming


def _derive_pw_key(password: str, salt: bytes, iterations: int = 100_000) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=iterations,
    )
    return kdf.derive(password.encode("utf-8"))


def encrypt_media_file(
    src_path: str | Path,
    dst_path: str | Path,
    recipient_public_key,
    *,
    sender_private_key=None,
    sender_name: str | None = None,
    password: str | None = None,
    progress_callback: Callable[[float], None] | None = None
) -> dict:
    """
    تشفير ملفات الفيديو والوسائط الكبيرة (MP4, MKV, AVI, MOV...) باستخدام
    تشفير متدفق عالي الأداء ومقفل بالمفتاح العام للمستلم عبر RSA-OAEP.
    """
    src = Path(src_path).expanduser().resolve()
    dst = Path(dst_path).expanduser().resolve()

    if not src.is_file():
        raise FileNotFoundError(f"ملف الوسائط غير موجود: {src}")

    total_size = src.stat().st_size
    rec_fp = fingerprint(recipient_public_key)

    # 1. توليد مفتاح جلسة عشوائي ومفتاح HMAC
    session_key = os.urandom(32)  # 256-bit AES key
    hmac_key = os.urandom(32)     # 256-bit HMAC key
    stream_iv = os.urandom(16)

    key_material_to_wrap = session_key + hmac_key

    # 2. طبقة الحماية بكلمة مرور إن وجدت
    pw_meta = {}
    if password:
        pw_salt = os.urandom(16)
        pw_nonce = os.urandom(12)
        pw_derived = _derive_pw_key(password, pw_salt)
        key_material_to_wrap = AESGCM(pw_derived).encrypt(pw_nonce, key_material_to_wrap, b"ALH_MEDIA_PW")
        pw_meta = {
            "password_protected": True,
            "pw_salt": base64.b64encode(pw_salt).decode(),
            "pw_nonce": base64.b64encode(pw_nonce).decode(),
        }
    else:
        pw_meta = {"password_protected": False}

    # 3. تغليف المفاتيح بواسطة المفتاح العام للمستلم (RSA-OAEP)
    wrapped_key = recipient_public_key.encrypt(
        key_material_to_wrap,
        padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    )

    # 4. بناء البيانات الوصفية (Metadata)
    metadata = {
        "content_type": "media_video",
        "original_name": src.name,
        "original_size": total_size,
        "recipient_fingerprint": rec_fp,
        "wrapped_key_len": len(wrapped_key),
        "stream_iv": base64.b64encode(stream_iv).decode(),
        **pw_meta
    }

    if sender_private_key:
        metadata["sender_fingerprint"] = fingerprint(sender_private_key.public_key())
        if sender_name:
            metadata["sender_name"] = sender_name

    meta_json = json.dumps(metadata, ensure_ascii=False).encode("utf-8")
    meta_len = len(meta_json)

    # 5. التشفير المتدفق عبر AES-256-CTR و HMAC-SHA256
    cipher = Cipher(algorithms.AES(session_key), modes.CTR(stream_iv))
    encryptor = cipher.encryptor()
    h = hmac.HMAC(hmac_key, hashes.SHA256())

    dst.parent.mkdir(parents=True, exist_ok=True)
    temp_dst = dst.with_suffix(dst.suffix + ".tmp")

    with open(src, "rb") as fin, open(temp_dst, "wb") as fout:
        # كتابة ترويسة الحاوية
        # MAGIC (13b) + meta_len (4b) + meta_json + wrapped_key
        fout.write(MAGIC_MEDIA_HEADER)
        fout.write(struct.pack(">I", meta_len))
        fout.write(meta_json)
        fout.write(wrapped_key)

        h.update(MAGIC_MEDIA_HEADER + meta_json + wrapped_key)

        bytes_processed = 0
        while True:
            chunk = fin.read(CHUNK_SIZE)
            if not chunk:
                break
            ct_chunk = encryptor.update(chunk)
            h.update(ct_chunk)
            fout.write(ct_chunk)

            bytes_processed += len(chunk)
            if progress_callback and total_size > 0:
                progress_callback(bytes_processed / total_size)

        final_ct = encryptor.finalize()
        if final_ct:
            h.update(final_ct)
            fout.write(final_ct)

        # حساب بصمة التحقق والنزاهة
        mac_tag = h.finalize()

        # توقيع رقمي للمرسل (اختياري)
        sig = b""
        if sender_private_key:
            sig = sender_private_key.sign(
                mac_tag,
                padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
                hashes.SHA256()
            )

        fout.write(mac_tag)
        if sig:
            fout.write(sig)

    if temp_dst.exists():
        if dst.exists():
            dst.unlink()
        temp_dst.rename(dst)

    metadata["output_path"] = str(dst)
    return metadata


def decrypt_media_file(
    src_path: str | Path,
    output_dir: str | Path,
    recipient_private_key,
    *,
    password: str | None = None,
    sender_public_key=None,
    progress_callback: Callable[[float], None] | None = None
) -> tuple[Path, dict]:
    """
    فك تشفير واستعادة ملف الوسائط / الفيديو باستخدام المفتاح الخاص للمستلم.
    Zero-Trust Fail-Closed: يرفض تماماً فتح الملف إذا لم يتطابق المفتاح الخاص.
    """
    src = Path(src_path).expanduser().resolve()
    out_root = Path(output_dir).expanduser().resolve()
    out_root.mkdir(parents=True, exist_ok=True)

    if not src.is_file():
        raise FileNotFoundError(f"الملف المشفر غير موجود: {src}")

    file_size = src.stat().st_size
    if file_size < len(MAGIC_MEDIA_HEADER) + 36:
        raise MediaDecryptionError("الملف ليس حاوية وسائط صالحة أو تالف")

    with open(src, "rb") as fin:
        magic = fin.read(len(MAGIC_MEDIA_HEADER))
        if magic != MAGIC_MEDIA_HEADER:
            raise MediaDecryptionError("الملف ليس حاوية وسائط معتمدة من منظومة حِصن")

        meta_len_bytes = fin.read(4)
        meta_len = struct.unpack(">I", meta_len_bytes)[0]
        meta_json = fin.read(meta_len)
        try:
            meta = json.loads(meta_json.decode("utf-8"))
        except Exception as e:
            raise MediaDecryptionError(f"فشل قراءة البيانات الوصفية للحاوية: {e}")

        # التحقق الصارم من بصمة المفتاح العام المستهدف
        expected_rec_fp = meta.get("recipient_fingerprint")
        actual_priv_fp = fingerprint(recipient_private_key.public_key())
        if expected_rec_fp and expected_rec_fp != actual_priv_fp:
            raise MediaDecryptionError(
                f"المفتاح الخاص المختار غير مطابق! تم تشفير هذا الفيديو لمفتاح آخر ببصمة ({expected_rec_fp[:16]}...)"
            )

        wrapped_key_len = int(meta.get("wrapped_key_len", 256))
        wrapped_key = fin.read(wrapped_key_len)

        # فك تغليف المفاتيح بواسطة RSA Private Key
        try:
            unwrapped_keys = recipient_private_key.decrypt(
                wrapped_key,
                padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
            )
        except Exception as e:
            raise MediaDecryptionError(f"فشل فك تغليف مفتاح الجلسة بالمفتاح الخاص المختار: {e}")

        # فك طبقة كلمة المرور إن وجدت
        if meta.get("password_protected", False):
            if not password:
                raise MediaDecryptionError("ملف الوسائط محمي برمز PIN إضافي؛ يرجى إدخال رمز فك القفل")
            pw_salt = base64.b64decode(meta["pw_salt"])
            pw_nonce = base64.b64decode(meta["pw_nonce"])
            pw_derived = _derive_pw_key(password, pw_salt)
            try:
                unwrapped_keys = AESGCM(pw_derived).decrypt(pw_nonce, unwrapped_keys, b"ALH_MEDIA_PW")
            except Exception:
                raise MediaDecryptionError("رمز PIN للحماية الإضافية غير صحيح")

        if len(unwrapped_keys) != 64:
            raise MediaDecryptionError("بيانات مفاتيح الجلسة غير صالحة")

        session_key = unwrapped_keys[:32]
        hmac_key = unwrapped_keys[32:64]
        stream_iv = base64.b64decode(meta["stream_iv"])

        header_end = fin.tell()
        sig_len = 256 if meta.get("sender_fingerprint") else 0
        if file_size < header_end + 32 + sig_len:
            # المفاتيح قد تكون بأحجام أخرى (384 أو 512 بايت)
            sig_len = 0

        # فحص وجود توقيع في الذيل
        tail_meta_size = 32 + sig_len
        payload_size = file_size - header_end - tail_meta_size

        cipher = Cipher(algorithms.AES(session_key), modes.CTR(stream_iv))
        decryptor = cipher.decryptor()
        h = hmac.HMAC(hmac_key, hashes.SHA256())
        h.update(MAGIC_MEDIA_HEADER + meta_json + wrapped_key)

        orig_filename = meta.get("original_name") or "restored_video.mp4"
        out_file = out_root / orig_filename
        temp_out = out_file.with_suffix(out_file.suffix + ".tmp")

        bytes_processed = 0
        with open(temp_out, "wb") as fout:
            while bytes_processed < payload_size:
                to_read = min(CHUNK_SIZE, payload_size - bytes_processed)
                chunk = fin.read(to_read)
                if not chunk:
                    break
                h.update(chunk)
                plain_chunk = decryptor.update(chunk)
                fout.write(plain_chunk)
                bytes_processed += len(chunk)

                if progress_callback and payload_size > 0:
                    progress_callback(bytes_processed / payload_size)

            final_plain = decryptor.finalize()
            if final_plain:
                fout.write(final_plain)

        expected_mac = fin.read(32)
        signature = fin.read(sig_len) if sig_len > 0 else None

        # التحقق من سلامة النزاهة MAC
        try:
            h.verify(expected_mac)
        except Exception:
            if temp_out.exists():
                temp_out.unlink()
            raise MediaDecryptionError("فشل فحص النزاهة HMAC: تم التلاعب بالبيانات أو الملف تالف!")

        # التحقق من التوقيع الرقمي للمرسل
        verified_sender = False
        if signature and sender_public_key:
            try:
                sender_public_key.verify(
                    signature,
                    expected_mac,
                    padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
                    hashes.SHA256()
                )
                verified_sender = True
            except Exception:
                pass

        meta["verified_sender"] = verified_sender

        if temp_out.exists():
            if out_file.exists():
                out_file.unlink()
            temp_out.rename(out_file)

        return out_file, meta

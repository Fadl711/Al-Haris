from __future__ import annotations

import base64
import json
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from al_haris.crypto.service import encrypt, decrypt
from al_haris.crypto.keys import fingerprint

PREFIX = "ALHARIS1."


def create(
    plaintext: str,
    recipient_public_key,
    sender_private_key=None,
    sender_name: str | None = None
) -> str:
    metadata = {"message": True, "sender": sender_name}
    if sender_private_key:
        signature = sender_private_key.sign(
            plaintext.encode("utf-8"),
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256()
        )
        metadata["signature"] = base64.b64encode(signature).decode()
        metadata["sender_fingerprint"] = fingerprint(sender_private_key.public_key())
        
    blob = encrypt(plaintext.encode("utf-8"), recipient_public_key, content_type="message", extra=metadata)
    return PREFIX + base64.urlsafe_b64encode(blob).decode()


def parse(text: str, recipient_private_key, sender_public_key=None) -> dict:
    if not text.strip().startswith(PREFIX):
        raise ValueError("صيغة الرسالة غير صحيحة؛ يجب أن تبدأ بـ ALHARIS1.")
    try:
        blob = base64.urlsafe_b64decode(text.strip()[len(PREFIX):].encode())
        data, meta = decrypt(blob, recipient_private_key)
        plaintext = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("الرسالة المفكوكة ليست نصًا صالحًا") from exc
        
    has_sig = bool(meta.get("signature"))
    sender_name = meta.get("sender")
    expected_sender_fp = meta.get("sender_fingerprint")
    
    sig_verified = False
    sig_failed = False
    status_msg = "رسالة مشفرة غير موقعة"
    
    if has_sig:
        if sender_public_key is not None:
            try:
                # التحقق المباشر من البصمة إن وجدت
                if expected_sender_fp:
                    actual_sender_fp = fingerprint(sender_public_key)
                    if expected_sender_fp != actual_sender_fp:
                        raise ValueError(f"بصمة مفتاح المرسل المختار لا تطابق بصمة الموقع الحقيقي ({expected_sender_fp[:16]}...)")

                sig_bytes = base64.b64decode(meta["signature"])
                sender_public_key.verify(
                    sig_bytes,
                    data,
                    padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
                    hashes.SHA256()
                )
                sig_verified = True
                status_msg = f"تم التحقق بنجاح من توقيع المرسل ({sender_name or 'معتمد'})"
            except Exception as e:
                sig_failed = True
                status_msg = f"فشل التحقق من توقيع المرسل (المفتاح لا يخص المرسل أو الرسالة معدلة: {e})"
        else:
            status_msg = f"الرسالة موقعة من ({sender_name or 'المرسل'})، ولكن لم يتم تحديد مفتاح المرسل العام للتحقق"

    return {
        "plaintext": plaintext,
        "signed": has_sig,
        "verified": sig_verified,
        "failed": sig_failed,
        "sender": sender_name,
        "sender_fingerprint": expected_sender_fp,
        "recipient_fingerprint": meta.get("recipient_fingerprint"),
        "status": status_msg
    }

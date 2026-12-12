from __future__ import annotations

import base64
import os
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from al_haris.container.format import pack, unpack
from al_haris.crypto.keys import fingerprint


class DecryptionError(ValueError):
    pass


def _derive_password_key(password: str, salt: bytes, iterations: int = 100_000) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=iterations,
    )
    return kdf.derive(password.encode("utf-8"))


def encrypt(
    data: bytes,
    public_key,
    *,
    sender_private_key=None,
    sender_name: str | None = None,
    password: str | None = None,
    content_type: str = "message",
    filename: str | None = None,
    extra: dict | None = None
) -> bytes:
    if not isinstance(data, bytes):
        raise TypeError("data must be bytes")
    
    aes_key = AESGCM.generate_key(256)
    nonce = os.urandom(12)
    
    rec_fp = fingerprint(public_key)
    metadata = {
        "content_type": content_type,
        "filename": filename,
        "cipher": "AES-256-GCM",
        "key_wrap": "RSA-OAEP-SHA256",
        "recipient_fingerprint": rec_fp,
        "password_protected": bool(password)
    }
    
    # Dual-Layer Password Protection
    key_to_wrap = aes_key
    if password:
        kdf_salt = os.urandom(16)
        pw_nonce = os.urandom(12)
        pw_key = _derive_password_key(password, kdf_salt)
        # Encrypt the data AES key with the password key
        encrypted_aes_key = AESGCM(pw_key).encrypt(pw_nonce, aes_key, b"ALHARIS_PW_LAYER")
        key_to_wrap = encrypted_aes_key
        metadata["kdf_salt"] = base64.b64encode(kdf_salt).decode()
        metadata["pw_nonce"] = base64.b64encode(pw_nonce).decode()
        metadata["kdf_iterations"] = 100_000

    if extra:
        metadata.update(extra)
        
    aad = (metadata["content_type"] + "|" + (filename or "")).encode("utf-8")
    ciphertext = AESGCM(aes_key).encrypt(nonce, data, aad)
    
    # Digital Signature by Sender (RSA-PSS)
    if sender_private_key:
        sig = sender_private_key.sign(
            ciphertext,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256()
        )
        metadata["signature"] = base64.b64encode(sig).decode()
        metadata["sender_fingerprint"] = fingerprint(sender_private_key.public_key())
        if sender_name:
            metadata["sender"] = sender_name

    wrapped = public_key.encrypt(
        key_to_wrap,
        padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    )
    
    return pack(
        wrapped + nonce + ciphertext,
        {
            **metadata,
            "aad": base64.b64encode(aad).decode(),
            "wrapped_key_bytes": len(wrapped),
            "nonce_bytes": len(nonce)
        }
    )


def decrypt(
    container_data: bytes,
    private_key,
    password: str | None = None,
    sender_public_key=None
) -> tuple[bytes, dict]:
    try:
        container = unpack(container_data)
        meta, payload = container.metadata, container.payload
        
        # 1. التحقق الصارم من بصمة المفتاح المستهدف إن وجدت في البيانات الوصفية
        expected_rec_fp = meta.get("recipient_fingerprint")
        if expected_rec_fp:
            actual_priv_fp = fingerprint(private_key.public_key())
            if expected_rec_fp != actual_priv_fp:
                raise DecryptionError(
                    f"المفتاح الخاص المختار خاطئ؛ تم تشفير هذه الحاوية لمفتاح آخر ببصمة ({expected_rec_fp[:16]}...)"
                )

        klen, nlen = int(meta["wrapped_key_bytes"]), int(meta["nonce_bytes"])
        if len(payload) <= klen + nlen:
            raise DecryptionError("الحاوية لا تحتوي على بيانات كافية أو تالفة")
            
        wrapped, nonce, ciphertext = payload[:klen], payload[klen:klen+nlen], payload[klen+nlen:]
        
        # 2. فك التغليف غير المتماثل بواسطة RSA Private Key
        unwrapped_key_material = private_key.decrypt(
            wrapped,
            padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
        )
        
        # 3. التحقق من طبقة كلمة المرور إن كانت مفعلة (Dual-Factor)
        is_pw_protected = meta.get("password_protected", False)
        if is_pw_protected:
            if not password:
                raise DecryptionError("هذه الحاوية محمية برمز سري (Password) إضافي؛ يرجى إدخال رمز فك القفل")
            
            kdf_salt = base64.b64decode(meta["kdf_salt"])
            pw_nonce = base64.b64decode(meta["pw_nonce"])
            iterations = int(meta.get("kdf_iterations", 100_000))
            pw_key = _derive_password_key(password, kdf_salt, iterations)
            
            try:
                aes_key = AESGCM(pw_key).decrypt(pw_nonce, unwrapped_key_material, b"ALHARIS_PW_LAYER")
            except Exception:
                raise DecryptionError("رمز الحماية السري (Password) للحاوية غير صحيح")
        else:
            aes_key = unwrapped_key_material

        aad = base64.b64decode(meta["aad"])
        plaintext = AESGCM(aes_key).decrypt(nonce, ciphertext, aad)
        
        # 4. فحص التوقيع الرقمي للمرسل إن وجد
        if "signature" in meta and sender_public_key:
            try:
                sig_bytes = base64.b64decode(meta["signature"])
                sender_public_key.verify(
                    sig_bytes,
                    ciphertext,
                    padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
                    hashes.SHA256()
                )
                meta["signature_verified"] = True
            except Exception:
                meta["signature_verified"] = False
                
        return plaintext, meta
    except DecryptionError:
        raise
    except Exception as exc:
        raise DecryptionError(f"فشل فك التشفير: المفتاح الخاص خاطئ أو رمز الحماية غير صحيح أو البيانات معدلة ({exc})") from exc

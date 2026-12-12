from __future__ import annotations

import base64
import hashlib
import json
import math
import struct
from pathlib import Path
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from al_haris.container.format import unpack, ContainerError
from al_haris.crypto.keys import fingerprint, formatted_fingerprint


def calculate_entropy(data: bytes) -> float:
    """حساب إنتروبيا شانون (Shannon Entropy) لتقدير عشوائية البيانات وكشف التشفير/الإخفاء (0.0 .. 8.0)"""
    if not data:
        return 0.0
    freq = {}
    for b in data:
        freq[b] = freq.get(b, 0) + 1
    total = len(data)
    entropy = 0.0
    for count in freq.values():
        p = count / total
        entropy -= p * math.log2(p)
    return entropy


def inspect_artifact(
    file_path: str | Path,
    sender_public_key=None,
    known_keys_dir: Path | None = None
) -> dict:
    """
    فحص جنائي متكامل لأي ملف أو حاوية مشفرة:
    - حساب البصمات الرقمية القياسية (SHA-256, SHA-512)
    - حساب درجة الإنتروبيا (عشوائية البايتات)
    - فحص بنية حاويات حِصن القياسية والوسائط
    - التحقق من هوية المستلم المطلوب وبصمته
    - التحقق الرياضي من التوقيع الرقمي RSA-PSS للمرسل
    """
    p = Path(file_path).expanduser().resolve()
    if not p.is_file():
        raise FileNotFoundError(f"الملف غير موجود: {p}")

    data = p.read_bytes()
    size = len(data)

    sha256 = hashlib.sha256(data).hexdigest()
    sha512 = hashlib.sha512(data).hexdigest()
    sample_entropy = calculate_entropy(data[:65536]) if size > 65536 else calculate_entropy(data)

    report = {
        "file_name": p.name,
        "file_size": size,
        "sha256": sha256,
        "sha512": sha512,
        "entropy": round(sample_entropy, 3),
        "entropy_status": "عالي جداً (مشفر أو مضغوط)" if sample_entropy > 7.5 else "طبيعي / نصي",
        "container_type": "ملف غير معروف",
        "is_alharis_container": False,
        "metadata": {},
        "signature_valid": None,
        "matching_local_key": None
    }

    # 1. فحص حاوية حِصن القياسية (.alh / .hisn)
    try:
        container = unpack(data)
        meta = container.metadata
        report["is_alharis_container"] = True
        report["container_type"] = f"حاوية حِصن قياسية ({meta.get('content_type', 'unknown')})"
        report["metadata"] = meta

        # فحص التوقيع الرقمي
        sig_b64 = meta.get("signature")
        if sig_b64 and sender_public_key:
            sig = base64.b64decode(sig_b64)
            aad = base64.b64decode(meta.get("aad", ""))
            klen, nlen = int(meta["wrapped_key_bytes"]), int(meta["nonce_bytes"])
            ciphertext = container.payload[klen+nlen:]
            try:
                sender_public_key.verify(
                    sig,
                    ciphertext,
                    padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
                    hashes.SHA256()
                )
                report["signature_valid"] = True
            except Exception:
                report["signature_valid"] = False

        rec_fp = meta.get("recipient_fingerprint")
        if rec_fp and known_keys_dir and known_keys_dir.exists():
            for pub in known_keys_dir.glob("*_public.pem"):
                try:
                    from al_haris.crypto.keys import load_public_key
                    k = load_public_key(pub)
                    if fingerprint(k) == rec_fp:
                        report["matching_local_key"] = pub.name.replace("_public.pem", "")
                        break
                except Exception:
                    pass

        return report
    except Exception:
        pass

    # 2. فحص حاوية الوسائط والفيديو (ALH_MEDIA)
    if data.startswith(b"ALH_MEDIA_v1\x00"):
        report["is_alharis_container"] = True
        report["container_type"] = "حاوية وسائط وفيديو مشفرة (Al-Hisn Media)"
        try:
            meta_len = struct.unpack(">I", data[13:17])[0]
            meta = json.loads(data[17:17+meta_len].decode("utf-8"))
            report["metadata"] = meta
            rec_fp = meta.get("recipient_fingerprint")
            if rec_fp and known_keys_dir and known_keys_dir.exists():
                for pub in known_keys_dir.glob("*_public.pem"):
                    try:
                        from al_haris.crypto.keys import load_public_key
                        k = load_public_key(pub)
                        if fingerprint(k) == rec_fp:
                            report["matching_local_key"] = pub.name.replace("_public.pem", "")
                            break
                    except Exception:
                        pass
        except Exception:
            pass
        return report

    # 3. فحص البوليغلوت (ALH_POLYGLOT)
    if b"ALH_POLYGLOT_v1\x00" in data:
        report["is_alharis_container"] = True
        report["container_type"] = "صورة مهجنة بوليغلوت (Al-Hisn Polyglot PNG)"
        report["metadata"]["polyglot_detected"] = True
        return report

    return report

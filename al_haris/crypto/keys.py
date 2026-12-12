from __future__ import annotations

import datetime
import hashlib
import os
import re
from dataclasses import dataclass
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa


class KeyErrorBase(Exception):
    """Base class for key-management failures."""


class KeyNotFoundError(KeyErrorBase):
    pass


class InvalidKeyError(KeyErrorBase):
    pass


@dataclass(frozen=True)
class KeyPair:
    name: str
    private_path: Path
    public_path: Path
    fingerprint: str
    encrypted_private: bool
    key_size: int = 2048


def _safe_name(name: str) -> str:
    value = re.sub(r"[^\w.-]+", "_", (name or "").strip(), flags=re.UNICODE).strip("._")
    if not value:
        raise ValueError("اسم المفتاح يجب أن يحتوي على أحرف أو أرقام صالحة")
    return value[:80]


def fingerprint(public_key) -> str:
    """حساب بصمة التشفير الرياضية SHA-256 للمفتاح العام."""
    der = public_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(der).hexdigest()


def formatted_fingerprint(public_key) -> str:
    """صيغة البصمة المقروءة بتنسيق SHA256 القياسي."""
    fp_hex = fingerprint(public_key)
    pairs = [fp_hex[i:i+2] for i in range(0, 32, 2)]
    return "SHA256:" + ":".join(pairs)


def is_private_key_encrypted(path: str | Path) -> bool:
    """فحص فوري ودقيق إذا كان المفتاح الخاص مشفراً بكلمة مرور دون الحاجة لتحميله كاملاً."""
    p = Path(path)
    if not p.is_file():
        return False
    data = p.read_bytes()
    return b"ENCRYPTED" in data or b"Proc-Type: 4,ENCRYPTED" in data or b"DEK-Info:" in data


def generate_key_pair(
    directory: str | Path,
    name: str,
    passphrase: str | None = None,
    key_size: int = 2048,
    overwrite: bool = False
) -> KeyPair:
    """
    توليد زوج مفاتيح RSA مع دقة متناهية وفحص لمعايير الحجم وكلمة المرور.
    الأحجام المدعومة: 2048, 3072, 4096 بت.
    """
    if key_size not in (2048, 3072, 4096):
        raise ValueError(f"حجم المفتاح {key_size} غير معتمد. الأحجام المعتمدة: 2048, 3072, 4096 بت")

    safe = _safe_name(name)
    root = Path(directory).expanduser().resolve()
    root.mkdir(parents=True, exist_ok=True)
    private_path = root / f"{safe}_private.pem"
    public_path = root / f"{safe}_public.pem"

    if not overwrite and (private_path.exists() or public_path.exists()):
        raise FileExistsError(f"يوجد زوج مفاتيح باسم '{safe}' مسبقًا؛ يرجى اختيار اسم آخر")

    if passphrase is not None and len(passphrase) < 8:
        raise ValueError("كلمة مرور المفتاح الخاص يجب ألا تقل عن 8 أحرف لضمان الأمان")

    # توليد المفتاح الرياضي
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    encryption = serialization.BestAvailableEncryption(passphrase.encode("utf-8")) if passphrase else serialization.NoEncryption()
    private_bytes = private_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, encryption)
    
    public_key = private_key.public_key()
    public_bytes = public_key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)

    # حفظ المفتاح الخاص مع تصاريح صارمة
    private_path.write_bytes(private_bytes)
    try:
        os.chmod(private_path, 0o600)
    except OSError:
        pass

    # حفظ المفتاح العام
    public_path.write_bytes(public_bytes)

    return KeyPair(
        name=safe,
        private_path=private_path,
        public_path=public_path,
        fingerprint=fingerprint(public_key),
        encrypted_private=bool(passphrase),
        key_size=key_size
    )


def load_private_key(path: str | Path, password: str | None = None):
    """تحميل المفتاح الخاص والتحقق من كلمة المرور بدقة تامة."""
    p = Path(path)
    if not p.is_file():
        raise KeyNotFoundError(f"لم يتم العثور على ملف المفتاح الخاص: {p}")
    try:
        pass_bytes = password.encode("utf-8") if password else None
        return serialization.load_pem_private_key(p.read_bytes(), password=pass_bytes)
    except TypeError as exc:
        raise InvalidKeyError("هذا المفتاح الخاص محمي بكلمة مرور؛ يرجى إدخال كلمة المرور الصحيحة") from exc
    except ValueError as exc:
        raise InvalidKeyError("كلمة مرور المفتاح الخاص غير صحيحة أو الملف تالف") from exc
    except Exception as exc:
        raise InvalidKeyError(f"تعذر قراءة المفتاح الخاص: {exc}") from exc


def load_public_key(path: str | Path):
    """تحميل المفتاح العام والتحقق من سلامة البنية."""
    p = Path(path)
    if not p.is_file():
        raise KeyNotFoundError(f"لم يتم العثور على ملف المفتاح العام: {p}")
    try:
        return serialization.load_pem_public_key(p.read_bytes())
    except Exception as exc:
        raise InvalidKeyError(f"ملف المفتاح العام غير صالح أو تالف: {exc}") from exc


def validate_pair(private_path: str | Path, public_path: str | Path, password: str | None = None) -> bool:
    """
    التحقق الرياضي الدقيق من تطابق المفتاح العام والخاص (Public Exponent e & Modulus n).
    """
    private = load_private_key(private_path, password)
    public = load_public_key(public_path)

    priv_pub = private.public_key()
    priv_nums = priv_pub.public_numbers()
    pub_nums = public.public_numbers()

    # فحص التطابق الرياضي المباشر لبنية RSA
    return (priv_nums.n == pub_nums.n) and (priv_nums.e == pub_nums.e)


def inspect_key_file(path: str | Path, password: str | None = None) -> dict:
    """
    استخراج تقرير تفصيلي متكامل ودقيق عن أي ملف مفتاح في المنظومة.
    """
    p = Path(path)
    if not p.is_file():
        raise KeyNotFoundError(f"الملف غير موجود: {p}")

    data = p.read_bytes()
    is_priv = b"PRIVATE KEY" in data
    is_enc = is_private_key_encrypted(p)
    stat = p.stat()
    mod_time = datetime.datetime.fromtimestamp(stat.st_mtime, tz=datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    result = {
        "file_name": p.name,
        "file_path": str(p),
        "file_size": stat.st_size,
        "modified_at": mod_time,
        "is_private": is_priv,
        "is_encrypted": is_enc,
        "algorithm": "RSA",
        "key_size": 2048,
        "public_exponent": 65537,
        "fingerprint": "—",
        "formatted_fp": "—",
        "status": "سليم"
    }

    try:
        if is_priv:
            priv_obj = load_private_key(p, password=password)
            pub_obj = priv_obj.public_key()
            result["key_size"] = priv_obj.key_size
            result["public_exponent"] = pub_obj.public_numbers().e
            result["fingerprint"] = fingerprint(pub_obj)
            result["formatted_fp"] = formatted_fingerprint(pub_obj)
        else:
            pub_obj = load_public_key(p)
            result["key_size"] = pub_obj.key_size
            result["public_exponent"] = pub_obj.public_numbers().e
            result["fingerprint"] = fingerprint(pub_obj)
            result["formatted_fp"] = formatted_fingerprint(pub_obj)
    except Exception as e:
        result["status"] = f"يتطلب كلمة مرور أو به خطأ: {e}"

    return result


def save_private_key(private_key, path: str | Path, passphrase: str | None = None):
    """حفظ كائن المفتاح الخاص إلى ملف مع تشفير اختياري بكلمة مرور."""
    p = Path(path)
    encryption = serialization.BestAvailableEncryption(passphrase.encode("utf-8")) if passphrase else serialization.NoEncryption()
    pem_bytes = private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        encryption
    )
    p.write_bytes(pem_bytes)
    try:
        os.chmod(p, 0o600)
    except OSError:
        pass


def change_private_key_passphrase(path: str | Path, old_passphrase: str | None, new_passphrase: str | None):
    """تغيير أو إزالة أو تعيين كلمة مرور جديدة للمفتاح الخاص بأمان."""
    priv = load_private_key(path, old_passphrase)
    if new_passphrase and len(new_passphrase) < 8:
        raise ValueError("كلمة المرور الجديدة يجب ألا تقل عن 8 أحرف لضمان الأمان")
    save_private_key(priv, path, new_passphrase)


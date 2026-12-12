from __future__ import annotations

import base64
import os
from pathlib import Path
from al_haris.crypto.service import encrypt, decrypt, DecryptionError

# قواميس التمويه المدمجة (Disguise Ciphers)
ARABIC_WORDS = [
    "شمس", "قمر", "نجم", "سحاب", "مطر", "بحر", "نهر", "جبل",
    "شجر", "زهر", "طير", "صقر", "غزال", "أسد", "فرس", "سيف",
    "درع", "رمح", "كتاب", "قلم", "لوح", "نور", "ضياء", "فجر",
    "صبح", "مساء", "ليل", "رياح", "نسيم", "واحة", "نخل", "تمر",
    "عسل", "مسك", "عنبر", "ياقوت", "زمرد", "لؤلؤ", "مرجان", "ذهب",
    "فضة", "حديد", "نحاس", "حرير", "صوف", "قطن", "كتان", "عطر",
    "ورد", "ياسمين", "قرنفل", "خزامى", "ريحان", "نعناع", "زعتر", "زيتون",
    "تين", "رمان", "عنب", "تفاح", "برتقال", "ليمون", "نخيل", "بستان"
]

EMOJI_CIPHER = [
    "😀", "😃", "😄", "😁", "😆", "😅", "😂", "🤣",
    "😊", "😇", "🙂", "🙃", "😉", "😌", "😍", "🥰",
    "😘", "😗", "😙", "😚", "😋", "😛", "😝", "😜",
    "🤪", "🤨", "🧐", "🤓", "😎", "🤩", "🥳", "😏",
    "🌟", "⚡", "🔥", "🌈", "☀️", "🌙", "⭐", "☁️",
    "🍎", "🍌", "🍉", "🍇", "🍓", "🍒", "🍑", "🍍",
    "🚗", "✈️", "🚀", "🛸", "⛵", "🚢", "🚲", "🏍️",
    "🛡️", "⚔️", "💎", "🔑", "📦", "📜", "🔒", "💡"
]

NATO_PHONETIC = [
    "Alfa", "Bravo", "Charlie", "Delta", "Echo", "Foxtrot", "Golf", "Hotel",
    "India", "Juliett", "Kilo", "Lima", "Mike", "November", "Oscar", "Papa",
    "Quebec", "Romeo", "Sierra", "Tango", "Uniform", "Victor", "Whiskey", "Xray",
    "Yankee", "Zulu", "Apex", "Beacon", "Cosmos", "Dawn", "Eagle", "Falcon",
    "Galaxy", "Harbor", "Island", "Jungle", "Knight", "Laser", "Matrix", "Nova",
    "Orbit", "Pioneer", "Quantum", "Radar", "Satellite", "Titan", "Ultra", "Vortex",
    "Wave", "Zenith", "Anchor", "Blade", "Comet", "Dynasty", "Eclipse", "Fusion",
    "Genesis", "Horizon", "Infinity", "Jupiter", "Krypton", "Legacy", "Mirage", "Nebula"
]

CIPHER_META = {
    "arabic": {"name": "كلمات عربية طبيعية", "desc": "قاموس مفردات عربية فصيحة", "words": ARABIC_WORDS},
    "emoji": {"name": "رموز تعبيرية بريئة", "desc": "أيقونات وفواكه وأشكال شائعة", "words": EMOJI_CIPHER},
    "nato": {"name": "ألفاظ الناتو العسكرية", "desc": "رموز المخابرات والاتصالات الدولية", "words": NATO_PHONETIC}
}

CIPHERS = {
    "arabic": ARABIC_WORDS,
    "arabic_words": ARABIC_WORDS,
    "emoji": EMOJI_CIPHER,
    "emojis": EMOJI_CIPHER,
    "nato": NATO_PHONETIC,
    "nato_phonetic": NATO_PHONETIC
}


def _bytes_to_base64_chunks(data: bytes, chunk_bits: int = 6) -> list[int]:
    """تحويل البايتات إلى مؤشرات 6 بت (0..63) تتطابق تماماً مع القواميس المكونة من 64 كلمة"""
    b64 = base64.b64encode(data).decode("ascii")
    # جدول Base64 القياسي: A-Z (0-25), a-z (26-51), 0-9 (52-61), + (62), / (63), = padding
    indices = []
    b64_chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    char_map = {c: i for i, c in enumerate(b64_chars)}
    for char in b64:
        if char in char_map:
            indices.append(char_map[char])
        elif char == "=":
            indices.append(64)  # رمز خاص بالحشو (Padding)
    return indices


def _chunks_to_bytes(indices: list[int]) -> bytes:
    b64_chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    chars = []
    for idx in indices:
        if 0 <= idx < 64:
            chars.append(b64_chars[idx])
        elif idx == 64:
            chars.append("=")
    b64_str = "".join(chars)
    return base64.b64decode(b64_str.encode("ascii"))


def cloak_bytes(data: bytes, cipher_name: str = "arabic") -> str:
    """تحويل بايتات مشفرة إلى نص مموه بكلمات بريئة"""
    words = CIPHERS.get(cipher_name, ARABIC_WORDS)
    indices = _bytes_to_base64_chunks(data)
    
    pad_word = "—" if cipher_name != "emoji" else "⚪"
    res_words = []
    for idx in indices:
        if idx < len(words):
            res_words.append(words[idx])
        else:
            res_words.append(pad_word)
    
    separator = " " if cipher_name != "arabic" else " "
    return separator.join(res_words)


def decloak_text(text: str, cipher_name: str = "arabic") -> bytes:
    """استرجاع البايتات المشفرة من النص المموه"""
    words = CIPHERS.get(cipher_name, ARABIC_WORDS)
    word_map = {w: i for i, w in enumerate(words)}
    pad_word = "—" if cipher_name != "emoji" else "⚪"
    
    tokens = text.strip().split()
    indices = []
    for t in tokens:
        if t in word_map:
            indices.append(word_map[t])
        elif t == pad_word or t == "=":
            indices.append(64)
            
    return _chunks_to_bytes(indices)


def encrypt_and_cloak(
    message: str | bytes,
    recipient_public_key,
    *,
    cipher_name: str = "arabic",
    sender_private_key=None,
    sender_name: str | None = None,
    password: str | None = None
) -> str:
    """
    تشفير الرسالة أولاً بالمفتاح العام للمستلم عبر RSA-OAEP + AES-256-GCM،
    ثم تمويه الحاوية الناتجة في نص بريء تماماً (Cloakify Evasion).
    """
    data = message.encode("utf-8") if isinstance(message, str) else message
    # 1. التشفير الهجين الأصيل بالمفتاح العام
    container = encrypt(
        data,
        recipient_public_key,
        sender_private_key=sender_private_key,
        sender_name=sender_name,
        password=password,
        content_type="cloaked_text"
    )
    # 2. التمويه النصي
    cloaked = cloak_bytes(container, cipher_name=cipher_name)
    prefix = f"[CLOAK:{cipher_name.upper()}]\n"
    return prefix + cloaked


def decloak_and_decrypt(
    cloaked_message: str,
    recipient_private_key,
    *,
    password: str | None = None,
    sender_public_key=None
) -> tuple[str, dict]:
    """
    إلغاء التمويه النصي ثم فك التشفير الصارم بالمفتاح الخاص للمستلم.
    Zero-Trust: يرفض تماماً إذا لم يكن المفتاح الخاص هو المفتاح المطابق.
    """
    text = cloaked_message.strip()
    cipher_name = "arabic"
    if text.startswith("[CLOAK:") and "]" in text:
        header_end = text.index("]")
        cipher_tag = text[7:header_end].lower()
        if cipher_tag in CIPHERS:
            cipher_name = cipher_tag
        text = text[header_end+1:].strip()

    # 1. إلغاء التمويه واستخراج بايتات الحاوية المشفرة
    try:
        container_bytes = decloak_text(text, cipher_name=cipher_name)
    except Exception as e:
        raise DecryptionError(f"فشل فك التمويه النصي: النص غير صالح أو غير مكتمل ({e})")

    # 2. فك التشفير الهجين عبر المفتاح الخاص للمستلم
    plain_bytes, meta = decrypt(
        container_bytes,
        recipient_private_key,
        password=password,
        sender_public_key=sender_public_key
    )

    return plain_bytes.decode("utf-8", errors="replace"), meta

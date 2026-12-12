from __future__ import annotations

import math
from pathlib import Path
from PIL import Image


def calculate_mse(image1: Image.Image | str | Path, image2: Image.Image | str | Path) -> float:
    """حساب متوسط الخطأ التربيعي (Mean Squared Error) بين صورتين."""
    img1 = Image.open(image1).convert("RGB") if isinstance(image1, (str, Path)) else image1.convert("RGB")
    img2 = Image.open(image2).convert("RGB") if isinstance(image2, (str, Path)) else image2.convert("RGB")

    if img1.size != img2.size:
        raise ValueError(f"أبعاد الصورتين غير متطابقة: {img1.size} != {img2.size}")

    b1 = img1.tobytes()
    b2 = img2.tobytes()

    total_error = sum((a - b) ** 2 for a, b in zip(b1, b2))
    return total_error / len(b1)


def calculate_psnr(image1: Image.Image | str | Path, image2: Image.Image | str | Path, max_val: float = 255.0) -> float:
    """حساب نسبة الإشارة إلى الضجيج (Peak Signal-to-Noise Ratio) بالديسيبل."""
    mse = calculate_mse(image1, image2)
    if mse == 0:
        return float("inf")
    return 20 * math.log10(max_val) - 10 * math.log10(mse)


def calculate_ssim(image1: Image.Image | str | Path, image2: Image.Image | str | Path) -> float:
    """
    حساب مؤشر التشابه الهيكلي (Structural Similarity Index Measure) بين صورتين.
    تنفيذ نقي ودقيق لا يتطلب مكتبات خارجية ضخمة.
    """
    img1 = Image.open(image1).convert("L") if isinstance(image1, (str, Path)) else image1.convert("L")
    img2 = Image.open(image2).convert("L") if isinstance(image2, (str, Path)) else image2.convert("L")

    if img1.size != img2.size:
        raise ValueError(f"أبعاد الصورتين غير متطابقة: {img1.size} != {img2.size}")

    b1 = list(img1.tobytes())
    b2 = list(img2.tobytes())
    n = len(b1)

    if n == 0:
        return 1.0

    mean1 = sum(b1) / n
    mean2 = sum(b2) / n

    var1 = sum((x - mean1) ** 2 for x in b1) / n
    var2 = sum((y - mean2) ** 2 for y in b2) / n
    covar = sum((x - mean1) * (y - mean2) for x, y in zip(b1, b2)) / n

    c1 = (0.01 * 255) ** 2
    c2 = (0.03 * 255) ** 2

    numerator = (2 * mean1 * mean2 + c1) * (2 * covar + c2)
    denominator = (mean1 ** 2 + mean2 ** 2 + c1) * (var1 + var2 + c2)

    return float(numerator / denominator) if denominator != 0 else 1.0


def calculate_ber(original_payload: bytes, extracted_payload: bytes) -> float:
    """حساب معدل الخطأ في البتات (Bit Error Rate)."""
    min_len = min(len(original_payload), len(extracted_payload))
    max_len = max(len(original_payload), len(extracted_payload))

    bit_errors = 0
    for i in range(min_len):
        diff = original_payload[i] ^ extracted_payload[i]
        bit_errors += bin(diff).count("1")

    # إضافة كل البتات الناقصة أو الزائدة كأخطاء
    bit_errors += (max_len - min_len) * 8
    total_bits = max_len * 8

    if total_bits == 0:
        return 0.0
    return bit_errors / total_bits


def calculate_capacity_utilization(payload_size_bytes: int, max_capacity_bytes: int) -> dict[str, float | int]:
    """حساب نسبة استغلال سعة الوسط الناقل."""
    if max_capacity_bytes <= 0:
        percentage = 0.0
    else:
        percentage = min(100.0, (payload_size_bytes / max_capacity_bytes) * 100)

    return {
        "payload_bytes": payload_size_bytes,
        "max_capacity_bytes": max_capacity_bytes,
        "remaining_bytes": max(0, max_capacity_bytes - payload_size_bytes),
        "utilization_percent": round(percentage, 2),
    }

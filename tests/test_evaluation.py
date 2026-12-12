from __future__ import annotations

import pytest
from PIL import Image
from al_haris.evaluation import (
    calculate_mse,
    calculate_psnr,
    calculate_ssim,
    calculate_ber,
    calculate_capacity_utilization,
)


def test_evaluation_identical_images():
    img1 = Image.new("RGB", (50, 50), color=(120, 150, 200))
    img2 = Image.new("RGB", (50, 50), color=(120, 150, 200))

    mse = calculate_mse(img1, img2)
    assert mse == 0.0

    psnr = calculate_psnr(img1, img2)
    assert psnr == float("inf")

    ssim = calculate_ssim(img1, img2)
    assert ssim == pytest.approx(1.0, rel=1e-3)


def test_evaluation_different_images():
    img1 = Image.new("RGB", (50, 50), color=(100, 100, 100))
    img2 = Image.new("RGB", (50, 50), color=(110, 110, 110))

    mse = calculate_mse(img1, img2)
    assert mse > 0.0

    psnr = calculate_psnr(img1, img2)
    assert 0 < psnr < 100.0

    ssim = calculate_ssim(img1, img2)
    assert 0.0 <= ssim <= 1.0


def test_bit_error_rate():
    data1 = b"Hello, Al-Haris Security!"
    data2 = b"Hello, Al-Haris Security!"
    assert calculate_ber(data1, data2) == 0.0

    # Flipping 1 bit in 1 byte
    data3 = bytearray(data1)
    data3[0] ^= 1  # 1 bit flipped
    ber = calculate_ber(data1, bytes(data3))
    assert ber == 1 / (len(data1) * 8)


def test_capacity_utilization():
    res = calculate_capacity_utilization(250, 1000)
    assert res["payload_bytes"] == 250
    assert res["max_capacity_bytes"] == 1000
    assert res["remaining_bytes"] == 750
    assert res["utilization_percent"] == 25.0

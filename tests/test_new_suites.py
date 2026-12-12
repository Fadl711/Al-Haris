from pathlib import Path
import tempfile
import pytest

from al_haris.crypto.keys import generate_key_pair, load_private_key, load_public_key
from al_haris.crypto.media import encrypt_media_file, decrypt_media_file, MediaDecryptionError
from al_haris.crypto.cloakify import encrypt_and_cloak, decloak_and_decrypt
from al_haris.crypto.service import DecryptionError
from al_haris.steganography.polyglot import create_encrypted_polyglot, extract_and_decrypt_polyglot
from al_haris.crypto.forensics import inspect_artifact


@pytest.fixture
def keys_dir(tmp_path):
    alice_kp = generate_key_pair(tmp_path, "Alice")
    bob_kp = generate_key_pair(tmp_path, "Bob")
    return {
        "dir": tmp_path,
        "alice_pub": load_public_key(alice_kp.public_path),
        "alice_priv": load_private_key(alice_kp.private_path),
        "bob_pub": load_public_key(bob_kp.public_path),
        "bob_priv": load_private_key(bob_kp.private_path),
    }


def test_media_video_encryption_zero_trust(keys_dir, tmp_path):
    # 1. Prepare video file
    video_file = tmp_path / "test_video.mp4"
    video_file.write_bytes(b"\x00\x00\x00\x18ftypmp42" + b"VIDEO_CONTENT_" * 500)

    enc_file = tmp_path / "test_video.mp4.alh"

    # 2. Encrypt for Alice
    encrypt_media_file(
        video_file,
        enc_file,
        keys_dir["alice_pub"],
        sender_private_key=keys_dir["bob_priv"],
        sender_name="Bob"
    )
    assert enc_file.exists()

    # 3. Bob tries to decrypt Alice's video -> MUST FAIL
    with pytest.raises(MediaDecryptionError) as exc_info:
        decrypt_media_file(enc_file, tmp_path / "bob_out", keys_dir["bob_priv"])
    assert "غير مطابق" in str(exc_info.value)

    # 4. Alice decrypts her video -> MUST SUCCEED
    out_file, meta = decrypt_media_file(
        enc_file,
        tmp_path / "alice_out",
        keys_dir["alice_priv"],
        sender_public_key=keys_dir["bob_pub"]
    )
    assert out_file.exists()
    assert out_file.read_bytes() == video_file.read_bytes()
    assert meta["verified_sender"] is True


def test_cloakify_text_zero_trust(keys_dir):
    secret_text = "وثيقة سرية للغاية: بيانات مشفرة بمفتاح أليس"
    
    # 1. Encrypt and cloak for Alice
    cloaked = encrypt_and_cloak(secret_text, keys_dir["alice_pub"], cipher_name="arabic")
    assert "[CLOAK:ARABIC]" in cloaked

    # 2. Bob tries to decloak and decrypt -> MUST FAIL
    with pytest.raises(DecryptionError):
        decloak_and_decrypt(cloaked, keys_dir["bob_priv"])

    # 3. Alice decloaks and decrypts -> MUST SUCCEED
    recovered, meta = decloak_and_decrypt(cloaked, keys_dir["alice_priv"])
    assert recovered == secret_text


def test_encrypted_polyglot_zero_trust(keys_dir, tmp_path):
    # Dummy PNG
    png_magic = b"\x89PNG\r\n\x1a\n"
    ihdr = b"\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x06\x00\x00\x00\x1f\x15\xc4\x89"
    iend = b"\x00\x00\x00\x00IEND\xaeB`\x82"
    cover_png = tmp_path / "cover.png"
    cover_png.write_bytes(png_magic + ihdr + iend)

    secret_file = tmp_path / "secret.txt"
    secret_file.write_text("ملف سري مدمج داخل البوليغلوت", encoding="utf-8")

    out_poly = tmp_path / "polyglot.png"

    # 1. Create polyglot for Alice
    create_encrypted_polyglot(cover_png, secret_file, out_poly, keys_dir["alice_pub"])
    assert out_poly.exists()
    assert out_poly.read_bytes().startswith(png_magic)  # Still a valid PNG header!

    # 2. Bob tries to extract -> MUST FAIL
    with pytest.raises(DecryptionError):
        extract_and_decrypt_polyglot(out_poly, tmp_path / "bob_out", keys_dir["bob_priv"])

    # 3. Alice extracts -> MUST SUCCEED
    out_secret, meta = extract_and_decrypt_polyglot(out_poly, tmp_path / "alice_out", keys_dir["alice_priv"])
    assert out_secret.read_text(encoding="utf-8") == "ملف سري مدمج داخل البوليغلوت"


def test_forensics_inspection(keys_dir, tmp_path):
    test_file = tmp_path / "test.bin"
    test_file.write_bytes(b"HELLO_WORLD_TEST")

    rep = inspect_artifact(test_file)
    assert rep["file_size"] == 16
    assert len(rep["sha256"]) == 64
    assert rep["is_alharis_container"] is False

from pathlib import Path
import pytest
from PIL import Image
from al_haris.crypto.keys import generate_key_pair, load_private_key, load_public_key, validate_pair
from al_haris.crypto.service import encrypt, decrypt, DecryptionError
from al_haris.messaging.service import create, parse
from al_haris.files.service import encrypt_path, restore
from al_haris.steganography.png import embed, extract


def test_key_pair_is_unique_and_valid(tmp_path):
    pair = generate_key_pair(tmp_path, "علي", "strong-pass")
    assert validate_pair(pair.private_path, pair.public_path, "strong-pass")
    with pytest.raises(FileExistsError):
        generate_key_pair(tmp_path, "علي")


def test_encrypt_decrypt_and_tamper(tmp_path):
    pair = generate_key_pair(tmp_path, "alice")
    pub, priv = load_public_key(pair.public_path), load_private_key(pair.private_path)
    blob = encrypt("رسالة آمنة".encode(), pub, filename="note.txt")
    assert decrypt(blob, priv)[0].decode() == "رسالة آمنة"
    tampered = bytearray(blob); tampered[-1] ^= 1
    with pytest.raises(DecryptionError):
        decrypt(bytes(tampered), priv)


def test_message_signature(tmp_path):
    alice = generate_key_pair(tmp_path, "alice")
    bob = generate_key_pair(tmp_path, "bob")
    msg = create("hello", load_public_key(bob.public_path), load_private_key(alice.private_path), "alice")
    result = parse(msg, load_private_key(bob.private_path), load_public_key(alice.public_path))
    assert result["plaintext"] == "hello" and result["verified"]


def test_folder_roundtrip(tmp_path):
    source = tmp_path / "مجلد"; (source / "فرعي").mkdir(parents=True)
    (source / "فرعي" / "ملف.txt").write_text("محتوى", encoding="utf-8")
    pair = generate_key_pair(tmp_path, "user")
    blob = encrypt_path(source, load_public_key(pair.public_path))
    restored, _ = restore(blob, load_private_key(pair.private_path), tmp_path / "out")
    assert (restored / "فرعي" / "ملف.txt").read_text(encoding="utf-8") == "محتوى"


def test_png_roundtrip(tmp_path):
    source = tmp_path / "source.png"; out = tmp_path / "out.png"
    Image.new("RGB", (100, 100), (120, 80, 40)).save(source)
    payload = b"secret payload"
    embed(source, out, payload)
    assert extract(out) == payload


def test_key_sizes_and_inspection(tmp_path):
    from al_haris.crypto.keys import inspect_key_file, is_private_key_encrypted, formatted_fingerprint
    # 2048-bit unencrypted
    k2048 = generate_key_pair(tmp_path, "k2048", key_size=2048)
    assert not is_private_key_encrypted(k2048.private_path)
    info_pub = inspect_key_file(k2048.public_path)
    assert info_pub["key_size"] == 2048
    assert info_pub["public_exponent"] == 65537
    assert info_pub["formatted_fp"].startswith("SHA256:")

    # 3072-bit encrypted
    k3072 = generate_key_pair(tmp_path, "k3072", passphrase="mypassword123", key_size=3072)
    assert is_private_key_encrypted(k3072.private_path)
    info_priv = inspect_key_file(k3072.private_path, password="mypassword123")
    assert info_priv["key_size"] == 3072
    assert validate_pair(k3072.private_path, k3072.public_path, password="mypassword123")


def test_wrong_key_and_signature_failures(tmp_path):
    alice = generate_key_pair(tmp_path, "alice_fail")
    bob = generate_key_pair(tmp_path, "bob_fail")
    charlie = generate_key_pair(tmp_path, "charlie_fail")

    # 1. تشفير موجه إلى Bob من Alice
    msg = create("سرية تامة", load_public_key(bob.public_path), load_private_key(alice.private_path), "alice")

    # فك التشفير بمفتاح Charlie (مفتاح خاطئ) يجب أن يفشل فوراً
    with pytest.raises(DecryptionError):
        parse(msg, load_private_key(charlie.private_path))

    # فك التشفير بمفتاح Bob (الصحيح) ولكن اختيار مفتاح Charlie كمرسل (مرسل خاطئ)
    res_wrong_sender = parse(msg, load_private_key(bob.private_path), sender_public_key=load_public_key(charlie.public_path))
    assert res_wrong_sender["plaintext"] == "سرية تامة"
    assert res_wrong_sender["failed"] is True
    assert res_wrong_sender["verified"] is False

    # فك التشفير بمفتاح Bob مع مفتاح Alice (الصحيح)
    res_valid = parse(msg, load_private_key(bob.private_path), sender_public_key=load_public_key(alice.public_path))
    assert res_valid["plaintext"] == "سرية تامة"
    assert res_valid["failed"] is False
    assert res_valid["verified"] is True


def test_dual_factor_password_encryption(tmp_path):
    pair = generate_key_pair(tmp_path, "dual_user")
    pub, priv = load_public_key(pair.public_path), load_private_key(pair.private_path)
    
    # تشفير بكلمة مرور + المفتاح العام
    secret_data = b"Double Security Layer"
    container = encrypt(secret_data, pub, password="super-secret-pin-1234")
    
    # 1. محاولة فك التشفير بدون كلمة المرور يجب أن تفشل
    with pytest.raises(DecryptionError, match="محمية برمز سري"):
        decrypt(container, priv)
        
    # 2. محاولة فك التشفير بكلمة مرور خاطئة يجب أن تفشل
    with pytest.raises(DecryptionError, match="غير صحيح"):
        decrypt(container, priv, password="wrong-password")
        
    # 3. محاولة فك التشفير بمفتاح خاص خاطئ حتى مع كلمة المرور الصحيحة يجب أن تفشل
    wrong_pair = generate_key_pair(tmp_path, "wrong_user")
    wrong_priv = load_private_key(wrong_pair.private_path)
    with pytest.raises(DecryptionError):
        decrypt(container, wrong_priv, password="super-secret-pin-1234")
        
    # 4. فك التشفير بالمفتاح الخاص الصحيح + كلمة المرور الصحيحة يجب أن ينجح تماماً
    plain, meta = decrypt(container, priv, password="super-secret-pin-1234")
    assert plain == secret_data
    assert meta["password_protected"] is True



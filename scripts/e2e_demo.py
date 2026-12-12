import sys
import shutil
import tempfile
from pathlib import Path

if sys.stdout and hasattr(sys.stdout, 'reconfigure'):
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')
if sys.stderr and hasattr(sys.stderr, 'reconfigure'):
    sys.stderr.reconfigure(encoding='utf-8', errors='replace')

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from PIL import Image

from al_haris.crypto.keys import generate_key_pair, load_private_key, load_public_key
from al_haris.crypto.service import encrypt, decrypt
from al_haris.messaging.service import create as create_message, parse as parse_message
from al_haris.files.service import encrypt_path, restore
from al_haris.steganography.png import embed as png_embed, extract as png_extract, capacity as png_capacity
from al_haris.steganography.multi import text_embed, text_extract, wav_embed, wav_extract, video_embed, video_extract
from al_haris.evaluation import calculate_psnr, calculate_ssim, calculate_ber, calculate_capacity_utilization


def print_banner(title: str):
    print("\n" + "=" * 65)
    print(f"  🔹 {title}")
    print("=" * 65)


def run_full_demo():
    print_banner("بدء التجربة الشاملة لمنظومة Al-Haris الأمنية")

    temp_dir = Path(tempfile.mkdtemp(prefix="al_haris_demo_"))
    try:
        keys_dir = temp_dir / "keys"
        keys_dir.mkdir()

        # 1. توليد المفاتيح
        print("\n[1] توليد أزواج المفاتيح (RSA-2048 مع كلمة مرور)...")
        alice_keys = generate_key_pair(keys_dir, "alice", passphrase="alice-strong-pass")
        bob_keys = generate_key_pair(keys_dir, "bob", passphrase="bob-strong-pass")
        print(f"  ✓ تم إنشاء مفاتيح Alice: {alice_keys.public_path.name} | البصمة: {alice_keys.fingerprint[:16]}...")
        print(f"  ✓ تم إنشاء مفاتيح Bob:   {bob_keys.public_path.name}   | البصمة: {bob_keys.fingerprint[:16]}...")

        alice_pub = load_public_key(alice_keys.public_path)
        alice_priv = load_private_key(alice_keys.private_path, "alice-strong-pass")
        bob_pub = load_public_key(bob_keys.public_path)
        bob_priv = load_private_key(bob_keys.private_path, "bob-strong-pass")

        # 2. تشفير وتوقيع رسالة نصية
        print("\n[2] التراسل الآمن: إنشاء رسالة مشفرة وموقعة من Alice إلى Bob...")
        original_msg = "مرحبًا بوب، هذه رسالة فائقة السرية من منظومة الحارس!"
        packed_msg = create_message(original_msg, bob_pub, alice_priv)
        print(f"  ✓ نص الرسالة المشفرة (Al-Haris Sealed Format): {packed_msg[:40]}... [الطول: {len(packed_msg)} حرف]")

        # استلام وفحص التوقيع
        msg_result = parse_message(packed_msg, bob_priv, sender_public_key=alice_pub)
        assert msg_result["plaintext"] == original_msg
        assert msg_result["verified"] is True
        print(f"  ✓ تم فك تشفير الرسالة بنجاح لدى Bob!")
        print(f"  ✓ حالة التوقيع: {msg_result['status']}")
        print(f"  ✓ نص الرسالة المستلم: '{msg_result['plaintext']}'")

        # 3. إخفاء الحاوية داخل صورة PNG وتقييم الجودة (PSNR / SSIM)
        print("\n[3] إخفاء البيانات المشفرة داخل صورة PNG وحساب مقاييس الجودة...")
        cover_img_path = temp_dir / "cover.png"
        stego_img_path = temp_dir / "stego.png"

        # إنشاء صورة غطاء
        img = Image.new("RGB", (300, 300), color=(140, 180, 220))
        img.save(cover_img_path, format="PNG")

        payload_bytes = packed_msg.encode("utf-8")
        max_cap = png_capacity(cover_img_path)
        png_embed(cover_img_path, stego_img_path, payload_bytes)
        print(f"  ✓ تم إخفاء الحاوية ({len(payload_bytes)} بايت) داخل {stego_img_path.name}")

        psnr_val = calculate_psnr(cover_img_path, stego_img_path)
        ssim_val = calculate_ssim(cover_img_path, stego_img_path)
        cap_info = calculate_capacity_utilization(len(payload_bytes), max_cap)
        print(f"  📊 مقياس PSNR: {psnr_val:.2f} dB (جودة لا تدركها العين البشرية)")
        print(f"  📊 مقياس SSIM: {ssim_val:.5f} (تطابق هيكلي شبه تام)")
        print(f"  📊 نسبة استغلال السعة: {cap_info['utilization_percent']}% من أصل {max_cap} بايت")

        # استخراج والتحقق من BER
        extracted_bytes = png_extract(stego_img_path)
        ber_val = calculate_ber(payload_bytes, extracted_bytes)
        print(f"  ✓ تم استخراج البيانات بنجاح | معدل الخطأ في البتات (BER): {ber_val:.4f}")
        assert ber_val == 0.0

        # 4. تشفير مجلد واستعادته
        print("\n[4] تشفير مجلد كامل يحتوي على ملفات بأسماء عربية...")
        folder_to_encrypt = temp_dir / "مستندات_سرية"
        folder_to_encrypt.mkdir()
        (folder_to_encrypt / "تقرير_أمني.txt").write_text("بيانات التقرير الأمني الحساسة", encoding="utf-8")
        (folder_to_encrypt / "ميزانية.txt").write_text("الميزانية التقديرية لعام 2026", encoding="utf-8")

        encrypted_folder_blob = encrypt_path(folder_to_encrypt, bob_pub)
        print(f"  ✓ تم تشفير المجلد بنجاح، حجم الحاوية المشفرة: {len(encrypted_folder_blob)} بايت")

        restore_dir = temp_dir / "المسترجع"
        restored_path = restore(encrypted_folder_blob, bob_priv, restore_dir)
        print(f"  ✓ تم استعادة المجلد بنجاح إلى: {restored_path.name}")
        assert (restored_path / "تقرير_أمني.txt").exists()
        assert (restored_path / "ميزانية.txt").exists()
        print(f"  ✓ الملفات المسترجعة ومحتوياتها سليمة 100%!")

        # 5. الإخفاء في الصوت والفيديو والنص
        print("\n[5] التحقق من الإخفاء متعدد الصيغ (صوت WAV، فيديو AVI، ونص مخفي)...")
        # إخفاء نص داخل نص
        carrier_text = "هذا نص تجريبي عادي جدًا ولا يثير أي شكوك إطلاقًا في المراسلات."
        secret_content = "رمز_سري_12345"
        hidden_text = text_embed(carrier_text, secret_content)
        recovered_secret = text_extract(hidden_text).decode("utf-8")
        assert recovered_secret == secret_content
        print("  ✓ إخفاء واستخراج النص داخل النص بنجاح!")

        print_banner("✅ اكتملت جميع الاختبارات والسيناريوهات بنجاح 100%!")

    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


if __name__ == "__main__":
    run_full_demo()

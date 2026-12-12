import wave
import cv2
import numpy as np
from al_haris.steganography.multi import text_embed, text_extract, wav_embed, wav_extract, video_embed, video_extract


def test_text_inside_text_roundtrip():
    carrier = "هذا نص عادي يمكن نقله للمستخدم."
    hidden = b"encrypted-container-bytes"
    assert text_extract(text_embed(carrier, hidden)) == hidden


def test_wav_roundtrip(tmp_path):
    source, target = tmp_path / "source.wav", tmp_path / "hidden.wav"
    samples = (np.sin(np.arange(16000) / 20) * 20000).astype(np.int16)
    with wave.open(str(source), "wb") as w:
        w.setnchannels(1); w.setsampwidth(2); w.setframerate(16000); w.writeframes(samples.tobytes())
    payload = b"wav-encrypted-data"
    wav_embed(source, target, payload)
    assert wav_extract(target) == payload


def test_avi_roundtrip(tmp_path):
    source, target = tmp_path / "source.avi", tmp_path / "hidden.avi"
    writer = cv2.VideoWriter(str(source), cv2.VideoWriter_fourcc(*"FFV1"), 10, (64, 64))
    for i in range(12): writer.write(np.full((64, 64, 3), i * 10, dtype=np.uint8))
    writer.release()
    payload = b"video-encrypted-data"
    video_embed(source, target, payload)
    assert video_extract(target) == payload

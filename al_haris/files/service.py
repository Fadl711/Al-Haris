from __future__ import annotations

import io
import tarfile
from pathlib import Path
from al_haris.crypto.service import encrypt, decrypt


def read_source(path: str | Path) -> tuple[bytes, str, str]:
    p = Path(path).expanduser().resolve()
    if not p.exists():
        raise FileNotFoundError(f"المسار غير موجود: {p}")
    if p.is_file():
        return p.read_bytes(), "file", p.name
    if p.is_dir():
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as archive:
            archive.add(p, arcname=p.name, recursive=True)
        return buf.getvalue(), "folder", p.name
    raise ValueError("المسار غير مدعوم")


def encrypt_path(
    path: str | Path,
    public_key,
    password: str | None = None,
    sender_private_key=None,
    sender_name: str | None = None
) -> bytes:
    data, kind, name = read_source(path)
    return encrypt(
        data,
        public_key,
        password=password,
        sender_private_key=sender_private_key,
        sender_name=sender_name,
        content_type=kind,
        filename=name
    )


def restore(
    container_data: bytes,
    private_key,
    output_dir: str | Path,
    password: str | None = None,
    sender_public_key=None
) -> tuple[Path, dict]:
    data, meta = decrypt(container_data, private_key, password=password, sender_public_key=sender_public_key)
    target = Path(output_dir).expanduser().resolve()
    target.mkdir(parents=True, exist_ok=True)
    name = Path(meta.get("filename") or "restored.bin").name
    if meta.get("content_type") == "folder":
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
            for member in archive.getmembers():
                destination = (target / member.name).resolve()
                if not str(destination).startswith(str(target)):
                    raise ValueError("مسار داخل الأرشيف غير آمن")
            if hasattr(tarfile, 'data_filter'):
                archive.extractall(target, filter='data')
            else:
                archive.extractall(target)
        return target / name, meta
    destination = target / name
    destination.write_bytes(data)
    return destination, meta

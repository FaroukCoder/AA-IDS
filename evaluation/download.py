"""Fetch the benchmark datasets into data/raw/ and verify their SHA-256 hashes.

    python -m evaluation.download
"""
from __future__ import annotations

import hashlib
import os
import shutil
import urllib.request
import zipfile

from .datasets import RAW

FILES = [
    # (target path under data/raw, url, sha256)
    ("cicids2017_improved/CICIDS2017_improved.zip",
     "https://intrusion-detection.distrinet-research.be/CNS2022/Datasets/CICIDS2017_improved.zip",
     "97fdb91d339e2d8cf5627f981b831e5e7e400b981c58181c451a38fd03c48883"),
    # UNSW-NB15 official split via a Hugging Face mirror whose file names are swapped;
    # content verified against the official record/class counts and pinned by hash.
    ("unsw_nb15/UNSW_NB15_training-set.csv",
     "https://huggingface.co/datasets/Mireu-Lab/UNSW-NB15/resolve/main/test.csv",
     "bec7dd5ec88dc2a0ccc7a07879d338395ed7421750f675fd0339e07dfe0648fa"),
    ("unsw_nb15/UNSW_NB15_testing-set.csv",
     "https://huggingface.co/datasets/Mireu-Lab/UNSW-NB15/resolve/main/train.csv",
     "734fe6642edf758f7c94d7d9149426b49d202fe8e7bf0bef47392489c3c0a559"),
]


def sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> None:
    for rel, url, digest in FILES:
        path = os.path.join(RAW, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        if not os.path.exists(path):
            print("downloading", url)
            tmp = path + ".part"
            with urllib.request.urlopen(url) as r, open(tmp, "wb") as f:
                shutil.copyfileobj(r, f)
            os.replace(tmp, path)
        got = sha256(path)
        if digest and got != digest:
            raise SystemExit(f"HASH MISMATCH {rel}: {got} != {digest}")
        print(f"ok  {rel}  {got}")
        if path.endswith(".zip"):
            with zipfile.ZipFile(path) as z:
                for name in z.namelist():  # refuse path traversal in archive members
                    if os.path.isabs(name) or ".." in name.replace("\\", "/").split("/"):
                        raise SystemExit(f"unsafe member in {rel}: {name}")
                z.extractall(os.path.dirname(path))


if __name__ == "__main__":
    main()

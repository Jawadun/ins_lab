
import hashlib
from pathlib import Path


def hash_file(input_path):
    sha256 = hashlib.sha256()

    with Path(input_path).open("rb") as file:
        for chunk in iter(lambda: file.read(4096), b""):
            sha256.update(chunk)

    digest = sha256.hexdigest()

    print("SHA-256 Hash:")
    print(digest)

    return digest

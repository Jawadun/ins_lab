
from pathlib import Path
import os

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.decrepit.ciphers.modes import CFB
from cryptography.hazmat.primitives.padding import PKCS7


BASE_DIR = Path(__file__).resolve().parent.parent
KEY_DIR = BASE_DIR / "keys"

MAGIC = b"L4AE"
HEADER_SIZE = 22

MODE_IDS = {
    "ECB": 1,
    "CFB": 2,
}


def load_or_create_key(bits: int) -> bytes:
    """Load an existing AES key or generate and save a new one."""
    if bits not in (128, 256):
        raise ValueError("AES key size must be 128 or 256 bits")

    KEY_DIR.mkdir(parents=True, exist_ok=True)
    key_path = KEY_DIR / f"aes{bits}.key"

    if key_path.exists():
        key = key_path.read_bytes()
        if len(key) * 8 != bits:
            raise ValueError(f"Invalid key file: {key_path}")
        return key

    key = os.urandom(bits // 8)

    # Create the key file with owner-only permissions.
    fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as file:
        file.write(key)

    return key


def encrypt_file(input_path: str, output_path: str,
                 bits: int, mode_name: str) -> None:
    mode_name = mode_name.upper()

    if mode_name not in MODE_IDS:
        raise ValueError("Mode must be ECB or CFB")

    key = load_or_create_key(bits)
    plaintext = Path(input_path).read_bytes()

    if mode_name == "ECB":
        iv = bytes(16)
        padder = PKCS7(algorithms.AES.block_size).padder()
        plaintext = padder.update(plaintext) + padder.finalize()
        cipher_mode = modes.ECB()
    else:
        iv = os.urandom(16)
        cipher_mode = CFB(iv)

    cipher = Cipher(algorithms.AES(key), cipher_mode)
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(plaintext) + encryptor.finalize()

    # File format: magic (4) + version (1) + mode (1)
    #              + IV (16) + ciphertext
    header = MAGIC + bytes([1, MODE_IDS[mode_name]]) + iv

    Path(output_path).write_bytes(header + ciphertext)

    print(f"Encryption successful: {output_path}")
    print(f"Algorithm: AES-{bits}-{mode_name}")
    print(f"Ciphertext size: {len(ciphertext)} bytes")


def decrypt_file(input_path: str, output_path: str,
                 bits: int) -> None:
    encrypted_data = Path(input_path).read_bytes()

    if len(encrypted_data) < HEADER_SIZE:
        raise ValueError("Invalid encrypted file")

    magic = encrypted_data[:4]
    version = encrypted_data[4]
    mode_id = encrypted_data[5]
    iv = encrypted_data[6:22]
    ciphertext = encrypted_data[22:]

    if magic != MAGIC or version != 1:
        raise ValueError("Unrecognized encrypted file format")

    if mode_id not in MODE_IDS.values():
        raise ValueError("Unsupported encryption mode")

    mode_name = next(
        name for name, value in MODE_IDS.items()
        if value == mode_id
    )

    key = load_or_create_key(bits)

    if mode_name == "ECB":
        cipher_mode = modes.ECB()
    else:
        cipher_mode = CFB(iv)

    cipher = Cipher(algorithms.AES(key), cipher_mode)
    decryptor = cipher.decryptor()
    plaintext = decryptor.update(ciphertext) + decryptor.finalize()

    if mode_name == "ECB":
        unpadder = PKCS7(algorithms.AES.block_size).unpadder()
        plaintext = unpadder.update(plaintext) + unpadder.finalize()

    Path(output_path).write_bytes(plaintext)

    print(f"Decryption successful: {output_path}")
    print(f"Algorithm: AES-{bits}-{mode_name}")
    print("Decrypted content:")
    print(plaintext.decode("utf-8", errors="replace"))

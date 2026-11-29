
from pathlib import Path
import os

from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization


BASE_DIR = Path(__file__).resolve().parent.parent
KEY_DIR = BASE_DIR / "keys"


def load_or_create_rsa_keys():
    KEY_DIR.mkdir(parents=True, exist_ok=True)

    private_path = KEY_DIR / "rsa_private.pem"
    public_path = KEY_DIR / "rsa_public.pem"

    if private_path.exists() and public_path.exists():
        private_key = serialization.load_pem_private_key(
            private_path.read_bytes(),
            password=None
        )
        public_key = serialization.load_pem_public_key(
            public_path.read_bytes()
        )
        return private_key, public_key

    if private_path.exists() or public_path.exists():
        raise ValueError(
            "Only one RSA key file exists. Restore or remove both key files."
        )

    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )

    public_key = private_key.public_key()

    private_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    )

    public_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

    fd = os.open(
        private_path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL,
        0o600
    )

    with os.fdopen(fd, "wb") as file:
        file.write(private_bytes)

    public_path.write_bytes(public_bytes)

    print("RSA-2048 key pair generated and saved.")

    return private_key, public_key


def encrypt_file(input_path, output_path):
    private_key, public_key = load_or_create_rsa_keys()

    plaintext = Path(input_path).read_bytes()

    ciphertext = public_key.encrypt(
        plaintext,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    Path(output_path).write_bytes(ciphertext)

    print("RSA encryption successful.")
    print(f"Encrypted file: {output_path}")
    print(f"Ciphertext size: {len(ciphertext)} bytes")


def decrypt_file(input_path, output_path):
    private_key, public_key = load_or_create_rsa_keys()

    ciphertext = Path(input_path).read_bytes()

    plaintext = private_key.decrypt(
        ciphertext,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    Path(output_path).write_bytes(plaintext)

    print("RSA decryption successful.")
    print(f"Decrypted file: {output_path}")
    print("Decrypted content:")
    print(plaintext.decode("utf-8", errors="replace"))



from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.exceptions import InvalidSignature

from crypto.rsa import load_or_create_rsa_keys


def sign_file(input_path, signature_path):
    private_key, _ = load_or_create_rsa_keys()

    data = Path(input_path).read_bytes()

    signature = private_key.sign(
        data,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )

    Path(signature_path).write_bytes(signature)

    print("Digital signature generated successfully.")
    print(f"Signature saved to: {signature_path}")


def verify_signature(input_path, signature_path):
    _, public_key = load_or_create_rsa_keys()

    data = Path(input_path).read_bytes()
    signature = Path(signature_path).read_bytes()

    try:
        public_key.verify(
            signature,
            data,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )

        print("Signature verification: VALID")
        return True

    except InvalidSignature:
        print("Signature verification: INVALID")
        return False

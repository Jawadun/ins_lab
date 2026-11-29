
from crypto.aes import encrypt_file, decrypt_file

configurations = [
    (128, "ECB"),
    (128, "CFB"),
    (256, "ECB"),
    (256, "CFB"),
]

for bits, mode in configurations:
    encrypted = f"output/aes{bits}_{mode}.enc"
    decrypted = f"output/aes{bits}_{mode}_decrypted.txt"

    print(f"\nTesting AES-{bits}-{mode}")

    encrypt_file(
        "input/message.txt",
        encrypted,
        bits,
        mode
    )

    decrypt_file(
        encrypted,
        decrypted,
        bits
    )

    with open("input/message.txt", "rb") as original:
        original_data = original.read()

    with open(decrypted, "rb") as result:
        decrypted_data = result.read()

    assert original_data == decrypted_data

    print("Verification: PASSED")

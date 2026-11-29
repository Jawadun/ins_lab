
from crypto.rsa import encrypt_file, decrypt_file

original = "input/message.txt"
encrypted = "output/rsa_encrypted.bin"
decrypted = "output/rsa_decrypted.txt"

print("Testing RSA encryption and decryption\n")

encrypt_file(original, encrypted)
decrypt_file(encrypted, decrypted)

with open(original, "rb") as f:
    original_data = f.read()

with open(decrypted, "rb") as f:
    decrypted_data = f.read()

assert original_data == decrypted_data

print("\nRSA verification: PASSED")

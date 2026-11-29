
from pathlib import Path

from crypto.aes import encrypt_file as aes_encrypt, decrypt_file as aes_decrypt
from crypto.rsa import encrypt_file as rsa_encrypt, decrypt_file as rsa_decrypt
from crypto.signature import sign_file, verify_signature
from crypto.hashing import hash_file
from crypto.benchmark import run_benchmark


BASE_DIR = Path(__file__).resolve().parent
INPUT_DIR = BASE_DIR / "input"
OUTPUT_DIR = BASE_DIR / "output"

INPUT_FILE = INPUT_DIR / "message.txt"


def show_menu():
    print("\n" + "=" * 48)
    print("       CSE-478 LAB 4")
    print("  Symmetric & Asymmetric Cryptography")
    print("=" * 48)
    print("1. AES Encryption")
    print("2. AES Decryption")
    print("3. RSA Encryption")
    print("4. RSA Decryption")
    print("5. RSA Digital Signature")
    print("6. Verify RSA Signature")
    print("7. SHA-256 File Hashing")
    print("8. Performance Benchmark")
    print("0. Exit")
    print("=" * 48)


def get_file_path(prompt, default_path):
    value = input(f"{prompt} [{default_path}]: ").strip()
    return Path(value) if value else default_path


def main():
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    while True:
        show_menu()
        choice = input("Enter your choice: ").strip()

        try:
            if choice == "1":
                print("\n--- AES Encryption ---")
                input_file = get_file_path("Input file", INPUT_FILE)

                bits = int(input("Key size (128/256): "))
                mode = input("Mode (ECB/CFB): ").strip().upper()

                output_file = OUTPUT_DIR / f"aes{bits}_{mode}.enc"

                aes_encrypt(input_file, output_file, bits, mode)

            elif choice == "2":
                print("\n--- AES Decryption ---")
                bits = int(input("Key size (128/256): "))
                mode = input("Mode (ECB/CFB): ").strip().upper()

                encrypted_file = OUTPUT_DIR / f"aes{bits}_{mode}.enc"
                decrypted_file = OUTPUT_DIR / f"aes{bits}_{mode}_decrypted.txt"

                aes_decrypt(encrypted_file, decrypted_file, bits)

            elif choice == "3":
                print("\n--- RSA Encryption ---")
                input_file = get_file_path("Input file", INPUT_FILE)
                output_file = OUTPUT_DIR / "rsa_encrypted.bin"

                rsa_encrypt(input_file, output_file)

            elif choice == "4":
                print("\n--- RSA Decryption ---")
                encrypted_file = OUTPUT_DIR / "rsa_encrypted.bin"
                decrypted_file = OUTPUT_DIR / "rsa_decrypted.txt"

                rsa_decrypt(encrypted_file, decrypted_file)

            elif choice == "5":
                print("\n--- RSA Digital Signature ---")
                input_file = get_file_path("Input file", INPUT_FILE)
                signature_file = OUTPUT_DIR / "message.sig"

                sign_file(input_file, signature_file)

            elif choice == "6":
                print("\n--- Verify RSA Signature ---")
                input_file = get_file_path("Input file", INPUT_FILE)
                signature_file = get_file_path(
                    "Signature file",
                    OUTPUT_DIR / "message.sig"
                )

                verify_signature(input_file, signature_file)

            elif choice == "7":
                print("\n--- SHA-256 File Hashing ---")
                input_file = get_file_path("Input file", INPUT_FILE)

                hash_file(input_file)

            
            elif choice == "8":
                print("\n--- Performance Benchmark ---")
                run_benchmark()

            elif choice == "0":
                print("\nExiting Lab 4 program.")
                break

            else:
                print("\nInvalid choice. Please select a valid option.")

        except FileNotFoundError as error:
            print(f"\nFile not found: {error}")

        except ValueError as error:
            print(f"\nInvalid input: {error}")

        except Exception as error:
            print(f"\nOperation failed: {error}")


if __name__ == "__main__":
    main()

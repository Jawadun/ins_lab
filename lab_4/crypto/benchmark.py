
import csv
import time
from pathlib import Path

import matplotlib.pyplot as plt

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.decrepit.ciphers.modes import CFB


BASE_DIR = Path(__file__).resolve().parent.parent
RESULTS_DIR = BASE_DIR / "results"

REPEATS = 10
AES_SIZES = [128, 192, 256]
RSA_SIZES = [1024, 1536, 2048, 3072, 4096]


def measure_aes():
    print("\nStarting AES benchmark...")

    # 64 KB of data for each AES operation
    plaintext = b"A" * (64 * 1024)
    results = []

    for bits in AES_SIZES:
        key = __import__("os").urandom(bits // 8)

        for mode_name in ["ECB", "CFB"]:
            iv = __import__("os").urandom(16)

            def encrypt():
                selected_mode = (
                    modes.ECB() if mode_name == "ECB" else CFB(iv)
                )
                encryptor = Cipher(
                    algorithms.AES(key), selected_mode
                ).encryptor()

                data = plaintext

                if mode_name == "ECB":
                    from cryptography.hazmat.primitives.padding import PKCS7
                    padder = PKCS7(128).padder()
                    data = padder.update(data) + padder.finalize()

                return encryptor.update(data) + encryptor.finalize()

            ciphertext = encrypt()

            def decrypt():
                selected_mode = (
                    modes.ECB() if mode_name == "ECB" else CFB(iv)
                )
                decryptor = Cipher(
                    algorithms.AES(key), selected_mode
                ).decryptor()

                data = decryptor.update(ciphertext) + decryptor.finalize()

                if mode_name == "ECB":
                    from cryptography.hazmat.primitives.padding import PKCS7
                    unpadder = PKCS7(128).unpadder()
                    data = unpadder.update(data) + unpadder.finalize()

                return data

            assert decrypt() == plaintext

            encryption_times = []
            decryption_times = []

            for _ in range(REPEATS):
                start = time.perf_counter()
                encrypt()
                encryption_times.append(time.perf_counter() - start)

                start = time.perf_counter()
                decrypted = decrypt()
                decryption_times.append(time.perf_counter() - start)

                assert decrypted == plaintext

            enc_avg = sum(encryption_times) / REPEATS
            dec_avg = sum(decryption_times) / REPEATS

            results.append({
                "algorithm": f"AES-{bits}-{mode_name}",
                "key_bits": bits,
                "mode": mode_name,
                "encryption_seconds": enc_avg,
                "decryption_seconds": dec_avg,
                "key_generation_seconds": 0
            })

            print(
                f"AES-{bits}-{mode_name}: "
                f"Encrypt={enc_avg:.6f}s, "
                f"Decrypt={dec_avg:.6f}s"
            )

    return results


def measure_rsa():
    print("\nStarting RSA benchmark...")

    # Small message to fit within RSA-OAEP limits
    plaintext = b"RSA benchmark test message"
    results = []

    for bits in RSA_SIZES:
        print(f"Generating RSA-{bits} key pair...")

        keygen_start = time.perf_counter()

        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=bits
        )
        public_key = private_key.public_key()

        keygen_time = time.perf_counter() - keygen_start

        def encrypt():
            return public_key.encrypt(
                plaintext,
                padding.OAEP(
                    mgf=padding.MGF1(hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None
                )
            )

        ciphertext = encrypt()

        def decrypt():
            return private_key.decrypt(
                ciphertext,
                padding.OAEP(
                    mgf=padding.MGF1(hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None
                )
            )

        assert decrypt() == plaintext

        encryption_times = []
        decryption_times = []

        for _ in range(REPEATS):
            start = time.perf_counter()
            encrypt()
            encryption_times.append(time.perf_counter() - start)

            start = time.perf_counter()
            decrypted = decrypt()
            decryption_times.append(time.perf_counter() - start)

            assert decrypted == plaintext

        enc_avg = sum(encryption_times) / REPEATS
        dec_avg = sum(decryption_times) / REPEATS

        results.append({
            "algorithm": f"RSA-{bits}",
            "key_bits": bits,
            "mode": "OAEP-SHA256",
            "encryption_seconds": enc_avg,
            "decryption_seconds": dec_avg,
            "key_generation_seconds": keygen_time
        })

        print(
            f"RSA-{bits}: "
            f"Encrypt={enc_avg:.6f}s, "
            f"Decrypt={dec_avg:.6f}s, "
            f"Key generation={keygen_time:.6f}s"
        )

    return results


def save_results(aes_results, rsa_results):
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)

    all_results = aes_results + rsa_results

    csv_path = RESULTS_DIR / "benchmark_results.csv"

    with csv_path.open("w", newline="") as file:
        writer = csv.DictWriter(
            file,
            fieldnames=[
                "algorithm",
                "key_bits",
                "mode",
                "encryption_seconds",
                "decryption_seconds",
                "key_generation_seconds"
            ]
        )
        writer.writeheader()
        writer.writerows(all_results)

    print(f"\nCSV saved: {csv_path}")

    # AES graph
    plt.figure(figsize=(9, 5))

    for mode_name in ["ECB", "CFB"]:
        selected = [
            item for item in aes_results if item["mode"] == mode_name
        ]
        sizes = [item["key_bits"] for item in selected]
        encryption = [item["encryption_seconds"] for item in selected]
        decryption = [item["decryption_seconds"] for item in selected]

        plt.plot(sizes, encryption, marker="o", label=f"{mode_name} Encryption")
        plt.plot(sizes, decryption, marker="s", label=f"{mode_name} Decryption")

    plt.xlabel("AES Key Size (bits)")
    plt.ylabel("Average Execution Time (seconds)")
    plt.title("AES Performance Benchmark")
    plt.xticks(AES_SIZES)
    plt.legend()
    plt.grid(True)
    plt.tight_layout()
    plt.savefig(RESULTS_DIR / "aes_benchmark.png", dpi=300)
    plt.close()

    # RSA graph
    plt.figure(figsize=(9, 5))

    sizes = [item["key_bits"] for item in rsa_results]
    encryption = [item["encryption_seconds"] for item in rsa_results]
    decryption = [item["decryption_seconds"] for item in rsa_results]

    plt.plot(sizes, encryption, marker="o", label="RSA Encryption")
    plt.plot(sizes, decryption, marker="s", label="RSA Decryption")

    plt.xlabel("RSA Key Size (bits)")
    plt.ylabel("Average Execution Time (seconds)")
    plt.title("RSA Performance Benchmark")
    plt.xticks(sizes)
    plt.legend()
    plt.grid(True)
    plt.tight_layout()
    plt.savefig(RESULTS_DIR / "rsa_benchmark.png", dpi=300)
    plt.close()

    print("Graphs saved:")
    print(RESULTS_DIR / "aes_benchmark.png")
    print(RESULTS_DIR / "rsa_benchmark.png")


def run_benchmark():
    aes_results = measure_aes()
    rsa_results = measure_rsa()

    save_results(aes_results, rsa_results)

    print("\nBenchmark completed successfully.")


if __name__ == "__main__":
    run_benchmark()

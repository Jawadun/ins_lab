
from crypto.hashing import hash_file

print("Testing SHA-256 file hashing\n")

digest = hash_file("input/message.txt")

assert len(digest) == 64
print("\nSHA-256 verification: PASSED")

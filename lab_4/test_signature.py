
from crypto.signature import sign_file, verify_signature

original = "input/message.txt"
signature = "output/message.sig"

print("Testing RSA digital signature\n")

sign_file(original, signature)

result = verify_signature(original, signature)
assert result is True

print("\nRSA signature verification: PASSED")

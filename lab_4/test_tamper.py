
from pathlib import Path
from crypto.signature import sign_file, verify_signature

original = Path("input/message.txt")
signature = "output/message.sig"
tampered = Path("output/tampered_message.txt")

# Sign the original file
sign_file(original, signature)

# Create a modified copy without changing the original
tampered.write_bytes(original.read_bytes() + b" MODIFIED")

# Verify the modified file using the original signature
result = verify_signature(tampered, signature)

assert result is False
print("\nTampering detection: PASSED")

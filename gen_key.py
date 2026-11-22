# Run once: python gen_key.py   (needs: pip install cryptography)
# Paste the output into the AUTH_PRIVATE_KEY env var on Render. Never commit it to git.
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
pem = key.private_bytes(
    serialization.Encoding.PEM,
    serialization.PrivateFormat.PKCS8,
    serialization.NoEncryption(),
).decode()
print(pem.replace("\n", "\\n"))
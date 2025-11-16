from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization,padding,hashes

with open('public_key.pem','rb') as f:
    public_key = serialization.load_pem_public_key(f.read())

signature = ""
entry=""

try:
    public_key.verify(
        signature,
        str(entry).encode(),
        padding.PSS(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )
    print("Signature is valid.")
except InvalidSignature:
    print("Signature is invalid.")  
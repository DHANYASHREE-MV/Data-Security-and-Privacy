from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes
import jwt, time, binascii

msg = input("Message to sign: ").encode() or b"Secure transaction"
user = input("Username: ").strip() or "alice"
secret = input("JWT secret (Enter for default): ").strip() or "secretkey"

# keys + sign/verify
priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
pub = priv.public_key()
sig = priv.sign(msg, padding.PKCS1v15(), hashes.SHA256())
pub.verify(sig, msg, padding.PKCS1v15(), hashes.SHA256())
print("Signature (hex):", binascii.hexlify(sig)[:64], "...")
print("✅ Signature verified for message:", msg.decode())

# JWT issue & verify
tok = jwt.encode({"user": user, "exp": time.time()+60}, secret, algorithm="HS256")
print("Token:", tok)
print("Verified user from token:", jwt.decode(tok, secret, algorithms=["HS256"])["user"])

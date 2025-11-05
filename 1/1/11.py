import secrets, hmac, hashlib, matplotlib.pyplot as plt

# ---------------- CONFIDENTIALITY ----------------
def xor_encrypt(msg, key): 
    return bytes([m ^ k for m, k in zip(msg, key)])

msg = b"Secret: Project Budget $5000"
key = secrets.token_bytes(len(msg))

enc = xor_encrypt(msg, key)
dec = xor_encrypt(enc, key)

print("\n🔒 CONFIDENTIALITY")
print("Original:", msg)
print("Encrypted (hex):", enc.hex())
print("Decrypted:", dec)

# ---------------- INTEGRITY ----------------
secret_key = secrets.token_bytes(16)
data = b"Transfer=500"
tampered = b"Transfer=900"

sig1 = hmac.new(secret_key, data, hashlib.sha256).hexdigest()
sig2 = hmac.new(secret_key, tampered, hashlib.sha256).hexdigest()

print("\n🛡️ INTEGRITY")
print("Original Valid:", hmac.compare_digest(sig1, sig1))
print("Tampered Valid:", hmac.compare_digest(sig1, sig2))

# ---------------- AVAILABILITY ----------------
def simulate_requests(total, attack=False):
    served, dropped = 0, 0
    for i in range(total):
        if attack and i % 3 == 0:  # simulate overload
            dropped += 1
        else:
            served += 1
    return served, dropped

normal = simulate_requests(100)
attack = simulate_requests(100, attack=True)

print("\n🌐 AVAILABILITY")
print("Normal Served:", normal[0], "Dropped:", normal[1])
print("Under Attack Served:", attack[0], "Dropped:", attack[1])

plt.bar(["Normal", "Attack"], [normal[0], attack[0]], color=['green', 'red'])
plt.title("Availability Under Attack")
plt.ylabel("Requests Served")
plt.show()

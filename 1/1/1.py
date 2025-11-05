"""
CIA Triad Simulation in Python
Author: Your Name
Description:
1) Confidentiality → One-Time Pad (XOR)
2) Integrity → HMAC-SHA256 Verification
3) Availability → Rate Limiting under Attack
"""

import secrets
import hmac
import hashlib
import pandas as pd
import matplotlib.pyplot as plt

# ------------------- 1) CONFIDENTIALITY -------------------

def otp_encrypt(data: bytes, key: bytes) -> bytes:
    """Encrypt/Decrypt using XOR one-time pad"""
    return bytes([d ^ k for d, k in zip(data, key)])

plaintext_msg = b"Confidential project budget: $5000"
key = secrets.token_bytes(len(plaintext_msg))
encrypted_msg = otp_encrypt(plaintext_msg, key)
decrypted_msg = otp_encrypt(encrypted_msg, key)

wrong_key = secrets.token_bytes(len(plaintext_msg))
fake_decryption = otp_encrypt(encrypted_msg, wrong_key)

print("\n🔒 CONFIDENTIALITY DEMO 🔒")
print("Plaintext →", plaintext_msg.decode())
print("Ciphertext (hex) →", encrypted_msg.hex())
print("Decrypted with correct key →", decrypted_msg.decode())
print("Decrypted with WRONG key →", fake_decryption)
print("Key length (bytes):", len(key))  # extra feature


# ------------------- 2) INTEGRITY -------------------

def generate_signature(msg: bytes, secret_key: bytes) -> str:
    """Generate HMAC-SHA256 signature"""
    return hmac.new(secret_key, msg, hashlib.sha256).hexdigest()

hmac_secret = secrets.token_bytes(32)
original_msg = b"Transfer=500,Acct=12345,TS=2025-08-25T08:00:00+05:30"
tampered_msg = b"Transfer=900,Acct=12345,TS=2025-08-25T08:00:00+05:30"

original_sig = generate_signature(original_msg, hmac_secret)
tampered_sig = generate_signature(tampered_msg, hmac_secret)

rows = [
    {"Label": "Original", "Message": original_msg.decode(),
     "HMAC": original_sig,
     "Valid": hmac.compare_digest(original_sig, generate_signature(original_msg, hmac_secret))},

    {"Label": "Tampered", "Message": tampered_msg.decode(),
     "HMAC": tampered_sig,
     "Valid": hmac.compare_digest(original_sig, generate_signature(tampered_msg, hmac_secret))}
]

integrity_table = pd.DataFrame(rows)

print("\n🛡️ INTEGRITY DEMO (HMAC) 🛡️")
for _, row in integrity_table.iterrows():
    print(f"{row['Label']} | {row['Message']} | Valid={row['Valid']}")


# ------------------- 3) AVAILABILITY -------------------

class RateLimiter:
    def __init__(self, rate_per_sec: float, burst: int):
        self.rate = rate_per_sec
        self.capacity = burst
        self.tokens = burst
        self.last = 0.0

    def allow(self, now: float) -> bool:
        if self.last == 0.0:
            self.last = now
        elapsed = now - self.last
        self.tokens = min(self.capacity, self.tokens + elapsed * self.rate)
        self.last = now
        if self.tokens >= 1.0:
            self.tokens -= 1.0
            return True
        return False

def simulate_requests(seconds=60, normal_rps=10, attack_rps=0,
                      attack_window=(0,0), rate_limit=10, burst=20):
    limiter = RateLimiter(rate_limit, burst)
    results = {"second": [], "served": [], "dropped": [], "arrivals": []}

    for t in range(seconds):
        current_attack_rps = attack_rps if (attack_window[0] <= t < attack_window[1]) else 0
        arrivals = normal_rps + current_attack_rps

        served = dropped = 0
        for i in range(arrivals):
            now = t + (i+0.5)/arrivals
            if limiter.allow(now):
                served += 1
            else:
                dropped += 1

        results["second"].append(t)
        results["served"].append(served)
        results["dropped"].append(dropped)
        results["arrivals"].append(arrivals)

    return pd.DataFrame(results)

# Normal scenario
baseline_df = simulate_requests(seconds=60, normal_rps=10, attack_rps=0)

# Attack scenario
attack_df = simulate_requests(seconds=60, normal_rps=10, attack_rps=30, attack_window=(15,45))

print("\n🌐 AVAILABILITY DEMO 🌐")
print("Normal traffic summary:")
print(baseline_df[["served", "dropped"]].sum())

print("\nAttack traffic summary:")
print(attack_df[["served", "dropped"]].sum())

drop_rate = attack_df["dropped"].sum() / attack_df["arrivals"].sum() * 100
print(f"Drop rate under attack: {drop_rate:.2f}%")  # extra feature

# Plot Attack scenario
plt.figure(figsize=(10,5))
plt.plot(attack_df["second"], attack_df["served"], 'g-', label="Served Requests")
plt.plot(attack_df["second"], attack_df["dropped"], 'r--', label="Dropped Requests")
plt.title("Availability Under Attack: Served vs Dropped")
plt.xlabel("Time (seconds)")
plt.ylabel("Requests")
plt.legend()
plt.grid(True)
plt.savefig("availability_attack.png")  # extra feature
plt.show()













import streamlit as st
import hashlib
import os
from datetime import datetime

# -------------------------------
# Streamlit page setup
# -------------------------------
st.set_page_config(page_title="🔐 Hash & Obfuscation Demos", layout="centered")
st.title("🔐 Practical Applications of Hashing & Obfuscation")
st.markdown("Select an option from the **main menu** below:")

# -------------------------------
# Main menu selection
# -------------------------------
choice = st.radio(
    "MAIN MENU",
    [
        "1. Run hash function demonstrations",
        "2. Run obfuscation demonstrations",
        "3. Interactive hash function demo",
        "4. Interactive obfuscation demo",
        "5. Create sample files",
        "6. Exit"
    ],
    index=0
)

# ------------------------------------------------
# 1️⃣ HASH FUNCTION DEMONSTRATIONS
# ------------------------------------------------
if choice.startswith("1"):
    st.header("🔐 Hash Function Demonstrations")

    sample_texts = ["hello", "password123", "StreamlitIsCool", "DataScience2025"]

    st.write("Here are examples of common hash algorithms for some sample strings:")

    results = []
    for text in sample_texts:
        md5 = hashlib.md5(text.encode()).hexdigest()
        sha1 = hashlib.sha1(text.encode()).hexdigest()
        sha256 = hashlib.sha256(text.encode()).hexdigest()
        results.append({"Text": text, "MD5": md5, "SHA1": sha1, "SHA256": sha256})

    st.table(results)
    st.info("✅ Hash functions are one-way transformations — useful for integrity checks, password storage, and digital signatures.")

# ------------------------------------------------
# 2️⃣ OBFUSCATION DEMONSTRATIONS
# ------------------------------------------------
elif choice.startswith("2"):
    st.header("🌀 Obfuscation Demonstrations")

    sample_code = """
def add(a, b):
    return a + b

print(add(5, 7))
"""
    st.subheader("Original Code:")
    st.code(sample_code, language="python")

    obfuscated_code = "".join([chr((ord(c) + 5) % 126) if c != "\n" else "\n" for c in sample_code])

    st.subheader("Obfuscated Version:")
    st.code(obfuscated_code, language="python")

    st.warning("⚠️ Obfuscation makes code harder to read or reverse engineer but does not make it secure on its own.")

# ------------------------------------------------
# 3️⃣ INTERACTIVE HASH FUNCTION DEMO
# ------------------------------------------------
elif choice.startswith("3"):
    st.header("💻 Interactive Hash Function Demo")

    user_input = st.text_input("Enter any text to hash:")
    if user_input:
        st.write("**MD5:**", hashlib.md5(user_input.encode()).hexdigest())
        st.write("**SHA1:**", hashlib.sha1(user_input.encode()).hexdigest())
        st.write("**SHA256:**", hashlib.sha256(user_input.encode()).hexdigest())

    st.info("📌 Try entering passwords, file names, or messages to see their unique hash digests.")

# ------------------------------------------------
# 4️⃣ INTERACTIVE OBFUSCATION DEMO
# ------------------------------------------------
elif choice.startswith("4"):
    st.header("🧩 Interactive Obfuscation Demo")

    user_code = st.text_area("Paste Python code to obfuscate:")
    if user_code:
        obfuscated = "".join([chr((ord(c) + 7) % 126) if c != "\n" else "\n" for c in user_code])
        st.subheader("🔒 Obfuscated Output:")
        st.code(obfuscated, language="python")

        deobfuscate = st.button("🔓 De-obfuscate")
        if deobfuscate:
            original = "".join([chr((ord(c) - 7) % 126) if c != "\n" else "\n" for c in obfuscated])
            st.subheader("📜 De-obfuscated Code:")
            st.code(original, language="python")

    st.warning("⚠️ This is a simple Caesar-style obfuscation. Real obfuscators use much more complex techniques.")

# ------------------------------------------------
# 5️⃣ CREATE SAMPLE FILES
# ------------------------------------------------
elif choice.startswith("5"):
    st.header("📁 Create Sample Files")

    file_content = f"Generated on {datetime.now()}\nThis is a sample file for hash/obfuscation demo.\n"
    filename = "sample_demo_file.txt"

    with open(filename, "w") as f:
        f.write(file_content)

    st.success(f"✅ Sample file '{filename}' created successfully!")
    with open(filename, "r") as f:
        st.text(f.read())

    with open(filename, "rb") as f:
        st.download_button("📥 Download Sample File", f, file_name=filename)

# ------------------------------------------------
# 6️⃣ EXIT
# ------------------------------------------------
elif choice.startswith("6"):
    st.header("👋 Exit")
    st.info("Thank you for exploring hash and obfuscation demos. You can close this browser tab to exit.")

# password_security_lab.py
# SAFE Password Security Lab (no cracking).
# - Strength checker (weak/medium/strong) using entropy estimate & composition rules
# - Optional check against a user-supplied "common passwords" list (awareness)
# - Brute-force "effort" simulation with a real-time progress bar (no actual cracking)
# - Analyze multiple passwords and export results as CSV/TXT
# - Supports long passwords (4+ chars and beyond)

"""
Password Security & Attack Simulation
Author: Your Name
Refactored for originality
"""

import io
import math
import time
import pandas as pd
import streamlit as st
import matplotlib.pyplot as plt

# --------------------------- Helpers ---------------------------

LOW_CHARS = set("abcdefghijklmnopqrstuvwxyz")
UP_CHARS = set("ABCDEFGHIJKLMNOPQRSTUVWXYZ")
NUMS = set("0123456789")
SYMBOLS = set(r""" !"#$%&'()*+,-./:;<=>?@[\]^_`{|}~""")  # printable ASCII symbols

def estimate_charset(pw: str) -> int:
    """Estimate charset size based on composition."""
    chars = 0
    if any(c in LOW_CHARS for c in pw): chars += 26
    if any(c in UP_CHARS for c in pw): chars += 26
    if any(c in NUMS for c in pw): chars += 10
    if any(c in SYMBOLS for c in pw): chars += len(SYMBOLS)
    if any(ord(c) > 126 for c in pw):  # Unicode bump
        chars += 100
    return max(chars, 1)

def calc_entropy(pw: str) -> float:
    if not pw:
        return 0.0
    return len(pw) * math.log2(estimate_charset(pw))

def entropy_to_label(bits: float) -> str:
    if bits < 35:
        return "weak"
    if bits < 60:
        return "medium"
    return "strong"

def calc_keyspace(pw: str) -> int:
    if not pw: return 0
    N = estimate_charset(pw)
    L = len(pw)
    try:
        return min(N ** L, int(10**15))  # cap
    except OverflowError:
        return int(10**15)

def format_big(n: int) -> str:
    if n >= 10**12: return f"{n/10**12:.1f}T"
    elif n >= 10**9: return f"{n/10**9:.1f}B"
    elif n >= 10**6: return f"{n/10**6:.1f}M"
    elif n >= 10**3: return f"{n/10**3:.1f}K"
    return f"{n:,}"

def analyze_password(pw: str, commons: set | None) -> dict:
    bits = calc_entropy(pw)
    label = entropy_to_label(bits)
    in_common = (pw in commons) if commons is not None else False
    if in_common: label = "weak"
    keyspace = calc_keyspace(pw)
    return {
        "password": pw,
        "length": len(pw),
        "charset_size": estimate_charset(pw),
        "entropy_bits": round(bits, 2),
        "strength": label,
        "in_common_list": bool(in_common),
        "keyspace_estimate": keyspace,
        "keyspace_display": format_big(keyspace),
    }

# --------------------------- UI ---------------------------

st.set_page_config(page_title="Password Strength & Attack Simulation", page_icon="🔑", layout="wide")
st.title("🔑 Password Strength & Attack Simulation")
st.caption("Educational tool for analyzing password strength and simulating brute-force cracking effort.")

tabs = st.tabs(["Check One", "Bulk Check", "Save Report", "Help"])

# ---- Sidebar (optional common password list) ----
with st.sidebar:
    st.header("Common Password List (Optional)")
    common_file = st.file_uploader("Upload TXT/CSV of common passwords", type=["txt", "csv"])
    commons_set = None
    if common_file is not None:
        try:
            raw = common_file.read().decode(errors="ignore")
            if common_file.name.lower().endswith(".csv"):
                df_tmp = pd.read_csv(io.StringIO(raw), header=None)
                commons_set = set(map(str, df_tmp.iloc[:,0].astype(str)))
            else:
                commons_set = set([line.strip() for line in raw.splitlines() if line.strip()])
            st.success(f"Loaded {len(commons_set):,} common passwords.")
        except Exception as e:
            st.error(f"Could not read list: {e}")

# --------------------------- Single Password ---------------------------

with tabs[0]:
    st.subheader("Single Password Analysis")
    pw = st.text_input("Enter a password", type="password")
    min_len = st.number_input("Minimum length policy", min_value=4, value=10, step=1)
    run = st.button("Analyze")

    if run:
        if not pw:
            st.warning("Enter a password first.")
        else:
            info = analyze_password(pw, commons_set)
            st.write("### Results")
            col1, col2, col3 = st.columns(3)
            col1.metric("Length", info["length"])
            col2.metric("Entropy (bits)", info["entropy_bits"])
            col3.metric("Strength", info["strength"].upper())

            st.write(f"Charset size: **{info['charset_size']}**")
            st.write(f"In common list: **{info['in_common_list']}**")

            # Suggestions
            suggestions = []
            if info["length"] < min_len:
                suggestions.append(f"Use at least {min_len} characters.")
            if info["strength"] != "strong":
                suggestions.append("Mix upper, lower, digits, and symbols.")
                suggestions.append("Prefer longer passphrases.")
            if info["in_common_list"]:
                suggestions.append("Avoid common/known passwords.")

            if suggestions:
                st.markdown("**Suggestions:**")
                for s in suggestions:
                    st.write("- " + s)

            # Simulation
            st.markdown("### Brute-force Simulation")
            attempts = info["keyspace_estimate"]
            gps = st.slider("Guesses/sec (hypothetical attacker)", 100, 500_000_000, 500_000, step=100)
            eta_seconds = max(1, (attempts // 2) / gps)

            # Show as readable time
            days = eta_seconds / (60*60*24)
            st.write(f"Keyspace: **{info['keyspace_display']}**")
            st.write(f"Median crack time: ~{eta_seconds:,.2f} sec (~{days:.2f} days)")

            # Progress bar
            prog = st.progress(0, text="Simulating…")
            max_runtime = 3.0
            steps = 100
            for i in range(steps + 1):
                time.sleep(max_runtime / steps)
                prog.progress(i/steps, text="Simulating…")
            st.success("Simulation complete.")

# --------------------------- Batch ---------------------------

with tabs[1]:
    st.subheader("Batch Password Analysis")
    upload = st.file_uploader("Upload TXT/CSV passwords", type=["txt","csv"], key="batch_upload")
    pasted = st.text_area("Paste passwords (one per line)", height=200)
    run_batch = st.button("Run Batch")

    pw_list = []
    if upload is not None:
        try:
            raw = upload.read().decode(errors="ignore")
            if upload.name.lower().endswith(".csv"):
                df_u = pd.read_csv(io.StringIO(raw), header=None)
                pw_list.extend([str(x) for x in df_u.iloc[:,0].astype(str).tolist()])
            else:
                pw_list.extend([line.strip() for line in raw.splitlines() if line.strip()])
        except Exception as e:
            st.error(f"Could not read file: {e}")
    if pasted.strip():
        pw_list.extend([line.strip() for line in pasted.splitlines() if line.strip()])

    if run_batch:
        if not pw_list:
            st.warning("No passwords provided.")
        else:
            rows = [analyze_password(p, commons_set) for p in pw_list]
            df = pd.DataFrame(rows)
            st.dataframe(df, use_container_width=True)

            # Pie chart
            counts = df["strength"].value_counts()
            fig, ax = plt.subplots()
            ax.pie(counts, labels=counts.index, autopct='%1.1f%%')
            st.pyplot(fig)

            st.session_state["last_analysis_df"] = df

# --------------------------- Export ---------------------------

with tabs[2]:
    st.subheader("Export Report")
    df = st.session_state.get("last_analysis_df")
    if df is None:
        st.info("Run a batch analysis first.")
    else:
        style = st.selectbox("Export format", ["CSV", "TXT"])
        if style == "CSV":
            st.download_button("Download CSV", data=df.to_csv(index=False).encode(),
                               file_name="password_report.csv", mime="text/csv")
        else:
            lines = []
            for cat in ["weak","medium","strong"]:
                lines.append(f"=== {cat.upper()} ===")
                sub = df[df["strength"] == cat]
                if sub.empty:
                    lines.append("(none)")
                else:
                    for _, r in sub.iterrows():
                        lines.append(f"- {r['password']} | len={r['length']} | bits={r['entropy_bits']}")
                lines.append("")
            txt_bytes = "\n".join(lines).encode()
            st.download_button("Download TXT", data=txt_bytes,
                               file_name="password_report.txt", mime="text/plain")

# --------------------------- Help ---------------------------

with tabs[3]:
    st.subheader("Help & Disclaimer")
    st.info("This tool is educational. It does NOT crack passwords, only simulates effort. "
            "Use it for teaching, awareness, and self-testing.")
























































































































































































































































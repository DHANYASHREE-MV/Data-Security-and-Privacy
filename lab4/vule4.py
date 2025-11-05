# vuln_app.py
import streamlit as st
import pandas as pd
import json
from pathlib import Path
from vuln_scanner import scan_path, scan_single_file_job, print_findings

st.set_page_config(page_title="🛡️ Static Vulnerability Scanner", layout="wide")

st.title("🛡️ Multi-language Static Vulnerability Scanner")
st.markdown(
    "Detect hardcoded secrets, weak crypto, insecure patterns, and more in your codebase with a single click."
)

# Sidebar for input
st.sidebar.header("⚙️ Scan Settings")
scan_type = st.sidebar.radio("Scan Type", ["Single File", "Full Project"])
ext_filter = st.sidebar.text_input("Extensions to include (e.g., .py .js .java)", value=".py .js .java")

# Choose file or folder
if scan_type == "Single File":
    file_path = st.file_uploader("📄 Upload a source file", type=None)
else:
    folder_path = st.text_input("📁 Enter path to a project folder")

run_scan = st.button("🚀 Scan Now")

if run_scan:
    with st.spinner("Scanning for vulnerabilities... 🔍"):
        findings = []

        # --- Run scan ---
        if scan_type == "Single File":
            if file_path:
                temp_file = Path("temp_uploaded_file")
                temp_file.write_bytes(file_path.read())
                findings = scan_single_file_job(str(temp_file))
                temp_file.unlink()
            else:
                st.error("Please upload a file first.")
        else:
            if folder_path and Path(folder_path).exists():
                include_exts = [e.strip().lower() for e in ext_filter.split()]
                findings = scan_path(Path(folder_path), include_exts=include_exts)
            else:
                st.error("Please enter a valid folder path.")

        # --- Display results ---
        if not findings:
            st.success("✅ No vulnerabilities found!")
        else:
            st.warning(f"⚠️ {len(findings)} potential vulnerabilities found!")

            # Convert findings to DataFrame
            df = pd.DataFrame([f.__dict__ for f in findings])
            severity_colors = {"HIGH": "#ff4d4f", "MEDIUM": "#faad14", "LOW": "#52c41a"}
            df["severity_colored"] = df["severity"].map(lambda s: f"**<span style='color:{severity_colors.get(s, 'white')}'>{s}</span>**")

            # Show table
            st.markdown("### 🧪 Scan Results")
            st.write(df[["file", "line_no", "rule_id", "rule_desc", "severity", "suggestion"]])

            # Download buttons
            json_data = json.dumps([f.__dict__ for f in findings], indent=2)
            csv_data = df.to_csv(index=False).encode()

            st.download_button("📥 Download JSON", data=json_data, file_name="vulnerabilities.json", mime="application/json")
            st.download_button("📥 Download CSV", data=csv_data, file_name="vulnerabilities.csv", mime="text/csv")

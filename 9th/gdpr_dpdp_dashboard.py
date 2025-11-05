# -----------------------------------------------------------
# Streamlit App: GDPR vs DPDP Act 2023 Case Study Dashboard
# Author: Dhanyashree M V
# Date: 29-10-2025
# -----------------------------------------------------------

import streamlit as st
import pandas as pd
from io import StringIO

# ---------------- PAGE CONFIG ----------------
st.set_page_config(page_title="GDPR vs DPDP Case Study", page_icon="⚖️", layout="wide")

# ---------------- TITLE ----------------
st.title("⚖️ GDPR vs DPDP Act 2023 - Case Study Dashboard")
st.caption("An interactive comparative analysis with DPO role explanation and mock incident report format")

# ---------------- SIDEBAR NAVIGATION ----------------
st.sidebar.title("🔍 Navigation")
choice = st.sidebar.radio(
    "Select Section:",
    ["🏠 Overview", "📊 Comparison Chart", "👩‍💼 DPO Role", "📄 Incident Report"]
)

# ---------------- OVERVIEW SECTION ----------------
if choice == "🏠 Overview":
    st.header("📘 Overview")
    st.markdown("""
    Welcome to the **GDPR vs DPDP Act 2023 Interactive Dashboard**.

    This tool helps you:
    - Compare key **data protection principles** between the **EU GDPR** and **India’s DPDP Act 2023**.
    - Understand the **role of a Data Protection Officer (DPO)**.
    - Explore a **sample Data Breach Incident Report** format.

    Use the left sidebar to navigate through sections.
    """)

# ---------------- COMPARATIVE CHART ----------------
elif choice == "📊 Comparison Chart":
    st.header("📊 Comparative Chart: GDPR vs DPDP Act 2023")

    data = {
        "Principle": [
            "Lawfulness, Fairness, Transparency",
            "Purpose Limitation",
            "Data Minimization",
            "Accuracy",
            "Storage Limitation",
            "Integrity and Confidentiality",
            "Accountability"
        ],
        "GDPR (EU)": [
            "Personal data must be processed lawfully, fairly, and in a transparent manner.",
            "Collected for specified, explicit, and legitimate purposes.",
            "Data collected should be limited to what is necessary for the purpose.",
            "Ensure personal data is accurate and up to date.",
            "Data should be kept no longer than necessary.",
            "Ensure appropriate security, confidentiality, and protection against unauthorized access.",
            "Controller is responsible for and must be able to demonstrate compliance."
        ],
        "DPDP Act 2023 (India)": [
            "Personal data must be processed lawfully for a lawful purpose with consent.",
            "Collected only for a specific and lawful purpose informed to the data principal.",
            "Limit processing to what is necessary to achieve the purpose.",
            "Ensure data is complete, accurate, and not misleading.",
            "Data should be stored only as long as necessary for its purpose.",
            "Implement reasonable security safeguards to prevent breach of personal data.",
            "Data fiduciary responsible for compliance with Act provisions."
        ]
    }

    df = pd.DataFrame(data)
    st.dataframe(df, use_container_width=True)

    csv = df.to_csv(index=False).encode("utf-8")
    st.download_button(
        "⬇️ Download Comparison Chart (CSV)",
        csv,
        "GDPR_vs_DPDP_Comparison.csv",
        "text/csv"
    )

# ---------------- DPO ROLE SECTION ----------------
elif choice == "👩‍💼 DPO Role":
    st.header("👩‍💼 Role of the Data Protection Officer (DPO)")

    st.markdown("""
    > The **Data Protection Officer (DPO)** ensures that organizations comply with data protection laws and ethical data-handling practices.

    ### 🔍 Responsibilities:
    - Monitors internal data processing and ensures compliance with GDPR/DPDP.
    - Acts as a liaison between the organization and regulatory authorities.
    - Conducts **Data Protection Impact Assessments (DPIA)**.
    - Trains employees on privacy principles.
    - Advises management on risk mitigation strategies.

    ### 💡 Tip:
    A DPO should be **independent**, **knowledgeable**, and **accessible** to both the organization and data subjects.
    """)

# ---------------- INCIDENT REPORT SECTION ----------------
elif choice == "📄 Incident Report":
    st.header("📄 Mock Data Breach Incident Report")

    incident_report = {
        "Incident ID": "INC-2025-001",
        "Date of Detection": "2025-10-28",
        "Reported By": "IT Security Team",
        "Description": "Unauthorized access to customer medical data detected in healthcare portal.",
        "Type of Breach": "Confidentiality breach",
        "Data Affected": "Name, Contact Info, Medical Records",
        "Immediate Actions Taken": [
            "Access blocked and server isolated",
            "Users notified within 24 hours",
            "Passwords reset for all accounts"
        ],
        "Impact Assessment": "High – involves sensitive health data.",
        "Mitigation Plan": "Enhanced firewall rules, multi-factor authentication, and staff training.",
        "DPO Remarks": "Investigation ongoing, regulatory authority informed within 72 hours."
    }

    report_buffer = StringIO()
    for key, value in incident_report.items():
        if isinstance(value, list):
            report_buffer.write(f"{key}:\n")
            for v in value:
                report_buffer.write(f"   - {v}\n")
        else:
            report_buffer.write(f"{key}: {value}\n")
    report_buffer.write("\nReport generated by: DPO Compliance Tool")

    report_text = report_buffer.getvalue()

    st.text_area("🧾 Incident Report Preview", report_text, height=300)

    st.download_button(
        "⬇️ Download Mock Incident Report",
        report_text,
        "Mock_Incident_Report.txt",
        "text/plain"
    )

# ---------------- FOOTER ----------------
st.markdown("""
---
📅 **Date:** 29 October 2025  
👩‍💻 **Prepared by:** Dhanyashree M V  
🏫 **Case Study:** Comparative analysis of GDPR & DPDP Act 2023
""")









































































































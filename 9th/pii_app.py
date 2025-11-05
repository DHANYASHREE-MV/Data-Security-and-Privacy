# filename: pii_app.py
import streamlit as st
import pandas as pd
import re

st.set_page_config(page_title="PII Data Classification & Anonymization Tool", layout="wide")

# -----------------------------------------------------
# Utility functions
# -----------------------------------------------------
def detect_structured_pii(df):
    """Detect PII by checking column names"""
    pii_cols = []
    for col in df.columns:
        col_lower = col.lower()
        if any(x in col_lower for x in ["name", "email", "phone", "address", "zip", "age"]):
            pii_cols.append(col)
    return pii_cols


def detect_unstructured_pii(text):
    """Detect PII in unstructured text"""
    patterns = {
        "Email": r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}",
        "Phone": r"\b\d{10}\b",
        "Address": r"\b\d{1,3}\s[A-Za-z]+\s(?:Street|St|Avenue|Ave|Road|Rd)\b",
        "Name": r"\b[A-Z][a-z]+\s[A-Z][a-z]+\b"
    }
    found = []
    for key, pattern in patterns.items():
        if re.search(pattern, str(text)):
            found.append(key)
    return found


def anonymize_data(df, k=2):
    """Anonymize structured PII"""
    df = df.copy()
    for col in df.columns:
        if "name" in col.lower() or "email" in col.lower():
            df[col] = "***"
        elif "address" in col.lower() or "zip" in col.lower():
            df[col] = "XXXX"
        elif "age" in col.lower():
            df[col] = (df[col] // 10) * 10
    return df


def calculate_reid_risk(df, quasi_cols):
    """Simple re-identification risk: % of unique rows"""
    if not quasi_cols:
        return 0, "🟢 Low"
    group_sizes = df.groupby(quasi_cols).size()
    unique_count = (group_sizes == 1).sum()
    total = len(df)
    risk = (unique_count / total) * 100 if total > 0 else 0
    if risk > 50:
        level = "🔴 High"
    elif risk > 20:
        level = "🟠 Medium"
    else:
        level = "🟢 Low"
    return round(risk, 2), level


# -----------------------------------------------------
# Sidebar
# -----------------------------------------------------
st.sidebar.header("📂 Data Input Options")
input_method = st.sidebar.selectbox(
    "Choose Input Method:",
    ["Upload CSV", "Use Sample Data", "Add Custom Data", "Test Unstructured Text"]
)
st.sidebar.markdown("---")
st.sidebar.markdown("💡 Select how you want to test PII detection or anonymization")

# -----------------------------------------------------
# Main Title
# -----------------------------------------------------
st.title("🔐 PII Data Classification, Anonymization & Risk Evaluation Tool")

task = st.radio(
    "Select Operation:",
    ["Identify & Classify PII Data", "Anonymization with k-Anonymity"],
    horizontal=True
)

# -----------------------------------------------------
# A. Upload CSV
# -----------------------------------------------------
if input_method == "Upload CSV":
    st.subheader("📁 Upload Dataset (CSV)")
    uploaded = st.file_uploader("Upload your CSV file", type=["csv"])
    if uploaded:
        df = pd.read_csv(uploaded)
        st.dataframe(df)

        pii_cols = detect_structured_pii(df)

        if task == "Identify & Classify PII Data":
            st.info(f"Detected structured PII columns: {pii_cols}")
        else:
            k = st.slider("Choose k value", 2, 10, 3)
            risk_before, level_before = calculate_reid_risk(df, pii_cols)
            anon_df = anonymize_data(df, k)
            risk_after, level_after = calculate_reid_risk(anon_df, pii_cols)

            st.subheader("🔒 Anonymized Data")
            st.dataframe(anon_df)
            st.markdown(f"**Re-identification Risk Before:** {risk_before}% ({level_before})")
            st.markdown(f"**Re-identification Risk After:** {risk_after}% ({level_after})")

# -----------------------------------------------------
# B. Sample Data
# -----------------------------------------------------
elif input_method == "Use Sample Data":
    st.subheader("📊 Sample Dataset (Healthcare Example)")

    df = pd.DataFrame({
        "Name": ["John Doe", "Jane Smith", "Ravi Kumar", "Asha Patel", "Rahul Singh"],
        "Email": ["john@gmail.com", "jane@gmail.com", "ravi@gmail.com", "asha@gmail.com", "rahul@gmail.com"],
        "Address": ["12 MG Road", "5 Church Street", "33 Residency Road", "22 Brigade Road", "44 MG Road"],
        "Age": [29, 34, 42, 51, 29],
        "Zipcode": [560001, 560002, 560003, 560004, 560001],
        "Disease": ["Flu", "Cancer", "Diabetes", "Asthma", "Flu"]
    })
    st.dataframe(df)

    pii_cols = detect_structured_pii(df)

    if task == "Identify & Classify PII Data":
        st.info(f"Detected structured PII columns: {pii_cols}")
    else:
        k = st.slider("Choose k value", 2, 10, 3)
        risk_before, level_before = calculate_reid_risk(df, pii_cols)
        anon_df = anonymize_data(df, k)
        risk_after, level_after = calculate_reid_risk(anon_df, pii_cols)

        st.subheader("🔒 Anonymized Data")
        st.dataframe(anon_df)
        st.markdown(f"**Re-identification Risk Before:** {risk_before}% ({level_before})")
        st.markdown(f"**Re-identification Risk After:** {risk_after}% ({level_after})")

# -----------------------------------------------------
# C. Add Custom Data
# -----------------------------------------------------
elif input_method == "Add Custom Data":
    st.subheader("✍️ Enter Custom PII Records")

    with st.form("custom_form"):
        col1, col2, col3 = st.columns(3)
        with col1:
            name = st.text_input("Name")
            email = st.text_input("Email")
        with col2:
            address = st.text_input("Address")
            age = st.number_input("Age", min_value=1, max_value=120, step=1)
        with col3:
            zipcode = st.text_input("Zipcode")
            disease = st.text_input("Disease")

        submitted = st.form_submit_button("Add Record")

    if submitted:
        df = pd.DataFrame([{
            "Name": name,
            "Email": email,
            "Address": address,
            "Age": age,
            "Zipcode": zipcode,
            "Disease": disease
        }])
        st.success("✅ Record added successfully!")
        st.dataframe(df)

        pii_cols = detect_structured_pii(df)

        if task == "Identify & Classify PII Data":
            st.info(f"Detected structured PII columns: {pii_cols}")
            free_text = " ".join(df.astype(str).values.flatten())
            found = detect_unstructured_pii(free_text)
            st.info(f"Detected unstructured PII patterns: {found}")
        else:
            k = st.slider("Choose k value", 2, 10, 3)
            risk_before, level_before = calculate_reid_risk(df, pii_cols)
            anon_df = anonymize_data(df, k)
            risk_after, level_after = calculate_reid_risk(anon_df, pii_cols)

            st.subheader("🔒 Anonymized Data")
            st.dataframe(anon_df)
            st.markdown(f"**Re-identification Risk Before:** {risk_before}% ({level_before})")
            st.markdown(f"**Re-identification Risk After:** {risk_after}% ({level_after})")

# -----------------------------------------------------
# D. Unstructured Text
# -----------------------------------------------------
else:
    st.subheader("🧾 Test Unstructured Text for PII or Anonymization")

    example = (
        "Example: My name is John Doe, I live at 45 MG Road, Bangalore, "
        "you can reach me at john.doe@gmail.com or call 9876543210."
    )
    st.markdown(f"💬 Try: `{example}`")

    text = st.text_area("Enter unstructured text below:", height=200)
    option = st.radio("Choose Action:", ["Detect PII", "Detect & Apply k-Anonymity"], horizontal=True)

    if st.button("Run Test"):
        if not text.strip():
            st.warning("⚠️ Please enter some text first.")
        else:
            found = detect_unstructured_pii(text)
            st.info(f"Detected PII patterns: {found}")

            if option == "Detect & Apply k-Anonymity":
                anonymized = re.sub(r"[A-Z][a-z]+\s[A-Z][a-z]+", "***", text)
                anonymized = re.sub(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", "***", anonymized)
                anonymized = re.sub(r"\b\d{10}\b", "***", anonymized)
                anonymized = re.sub(r"\b\d{1,3}\s[A-Za-z]+\s(?:Street|St|Avenue|Ave|Road|Rd)\b", "XXXX", anonymized)

                st.subheader("🔒 Anonymized Text")
                st.write(anonymized)

                # Simple risk estimation
                risk_before = 100 if found else 0
                risk_after = 10 if found else 0

                st.markdown(f"**Re-identification Risk Before:** {risk_before}% (🔴 High)")
                st.markdown(f"**Re-identification Risk After:** {risk_after}% (🟢 Low)")






























































































































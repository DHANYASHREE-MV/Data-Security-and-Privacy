import streamlit as st
import subprocess
import os
import json
from pathlib import Path
import shutil

# -------------------------------
# Streamlit UI
# -------------------------------
st.set_page_config(page_title="SAFE Malware Simulator", layout="centered")

st.title("🧩 SAFE Malware Behavior Simulator")
st.write("This educational tool simulates malware *behaviors* safely in a sandbox environment.")

# -------------------------------
# Input Controls
# -------------------------------
sandbox_dir = st.text_input("Sandbox Directory", "./sandbox")
scenario = st.selectbox(
    "Select Scenario",
    ["benign", "ransomware", "keylogger", "worm"],
    index=0
)
duration = st.text_input("Duration (e.g., 5s, 2m)", "8s")
prevent = st.checkbox("Enable Prevention (block & quarantine)")
ack = st.checkbox("I understand this is a simulation (required)")

run_button = st.button("🚀 Run Simulation")

# -------------------------------
# Run Simulation
# -------------------------------
if run_button:
    if not ack:
        st.error("You must acknowledge that this is a safe simulation.")
    else:
        st.info(f"Starting '{scenario}' scenario...")

        sandbox = Path(sandbox_dir)
        if sandbox.exists():
            shutil.rmtree(sandbox)
        sandbox.mkdir(parents=True, exist_ok=True)

        cmd = [
            "python",
            "Simulator.py",
            "--sandbox", sandbox_dir,
            "--scenario", scenario,
            "--duration", duration,
            "--i-understand-this-is-a-simulation"
        ]
        if prevent:
            cmd.append("--prevent")

        try:
            with st.spinner("Simulation running..."):
                result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
            
            if result.returncode == 0:
                st.success("Simulation completed successfully ✅")
            else:
                st.error(f"Simulation exited with error code {result.returncode}")

            # -------------------------------
            # Show Output Logs & Summary
            # -------------------------------
            log_file = Path(sandbox_dir) / "logs" / "events.jsonl"
            summary_file = Path(sandbox_dir) / "logs" / "summary.json"

            if summary_file.exists():
                summary_data = json.loads(summary_file.read_text())
                st.subheader("📊 Simulation Summary")
                st.json(summary_data)
            else:
                st.warning("Summary file not found.")

            if log_file.exists():
                st.subheader("📄 Event Log (last 20 events)")
                lines = log_file.read_text().strip().splitlines()[-20:]
                for line in lines:
                    st.text(line)
            else:
                st.warning("No event logs found.")

        except subprocess.TimeoutExpired:
            st.error("Simulation timed out.")
        except Exception as e:
            st.error(f"Error: {e}")

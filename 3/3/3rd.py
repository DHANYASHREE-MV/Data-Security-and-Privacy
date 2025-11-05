import random
demo = ["alice@example.com","bob@evil.com","carol@example.org","team@bad.example"]
mails = input("Enter emails (comma separated) or press Enter for demo: ").split(',') if input else demo
if not mails[0]: mails = demo

SUSP = {"evil.com","bad.example"}
for m in [x.strip() for x in mails]:
    risk = 0.3 + 0.5*(any(d in m for d in SUSP)) + random.uniform(0,0.2)
    print(f"{m:25} | Risk={risk:.2f} -> {'⚠ Compromised' if risk>0.7 else '✅ Safe'}")
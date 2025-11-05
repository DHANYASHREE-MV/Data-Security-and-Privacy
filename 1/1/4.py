#!/usr/bin/env python3
import re,sys,pathlib
P = {
 "eval":re.compile(r"\beval\s*\(",re.I),
 "exec":re.compile(r"\bexec\s*\(",re.I),
 "cred":re.compile(r"(?i)\b(password|secret|api[_-]?key|token)\b\s*[:=]\s*['\"].+?['\"]"),
 "pickle":re.compile(r"\bpickle\.(load|loads)\s*\(",re.I),
 "shell":re.compile(r"\bshell\s*=\s*True",re.I)
}
def scan(text,src="(stdin)"):
  for k,p in P.items():
    for m in p.finditer(text):
      ln=text.count("\n",0,m.start())+1
      print(f"{src}: {k} @ line {ln}: {text.splitlines()[ln-1].strip()[:120]}")
if len(sys.argv)>1:
  p=pathlib.Path(sys.argv[1])
  if p.is_dir():
    [scan(f.read_text(errors="ignore"),str(f)) for f in p.rglob("*.*")]
  else: scan(p.read_text(errors="ignore"),str(p))
else:
  print("Paste code, EOF to finish:"); scan(sys.stdin.read())

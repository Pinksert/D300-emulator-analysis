import json
from pathlib import Path
d = json.loads(Path(__file__).with_name("static_r20.json").read_text())
for r in d["disasm"]["handler_entry_0x167EC0"]:
    print(r["pc"], r["mn"], r["vals"])

import json
from pathlib import Path
p = Path(__file__).with_name("static_r20.json")
d = json.loads(p.read_text())
for r in d["gp_refs"]:
    print(r)
print("=== IPC -> GP:", d["ipc_calls_gp_path"])

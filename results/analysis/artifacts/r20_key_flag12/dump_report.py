import json
from pathlib import Path
root = Path(__file__).resolve().parents[4]
d = json.loads((root / "results/analysis/artifacts/r20_key_flag12/r20_key_flag12.json").read_text())
for tag, v in d["cases"].items():
    print("====", tag, "steps=", v["trace"]["steps"], "accepts=", v["accepts"],
          "clients=", v["sock_clients"], "ipc_log=", v["ipc_log"][:2])
    print("  flag12=", hex(v["flag12"]), "cmd=", hex(v["gp"]["cmd_u16"]),
          "d64=", hex(v["gp"]["d64"]), "ptr9C=", hex(v["gp"]["ptr_9C"]),
          "chkA4=", hex(v["gp"]["chk_A4"]), "ipc_rx=", v["ipc_rx"])
    print("  A106B=", v["bytes"]["A106B"], "A0284=", v["bytes"]["A0284"],
          "D078=", hex(v["bytes"]["D078"]))
    for n, f in v["tcbs"].items():
        print("  ", n, "state=", hex(f["state"]), "wf=", hex(f["wfmode"]),
              "wai=", hex(f["waiptn"]))
    nz = {k: c for k, c in v["trace"]["counts"].items() if c}
    print("  nonzero=", nz)
print("PASS", d["pass"], "FAIL", len(d["fail"]), "INFO", d["infos"])

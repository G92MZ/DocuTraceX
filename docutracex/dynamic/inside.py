# Runs INSIDE the disposable sandbox distro, as the non-root user dtx, under the tool's venv python.
# It is not imported by DocuTraceX: its source is sent on stdin with the sample after it (see runs.py), so
# nothing is written to the image and the sample never touches a Windows path.
# Globals given by the bootstrap: D = 4-byte length + JSON config + sample bytes.
import json
import signal
import sys
import threading
import time

CFG_LEN = int.from_bytes(D[:4], "big")  # noqa: F821
CFG = json.loads(D[4:4 + CFG_LEN])  # noqa: F821
SAMPLE = D[4 + CFG_LEN:]  # noqa: F821
T0 = time.time()
STATE = {"phase": "loading"}
STOP = threading.Event()
STOPPERS = []


def _on_stop(_sig, _frm):
    # Stop button / time limit: end the emulation but still report everything seen so far.
    STOP.set()
    for f in STOPPERS:
        try:
            f()
        except Exception:  # noqa: BLE001, S110
            pass


signal.signal(signal.SIGUSR1, _on_stop)


def emit(kind, obj):
    sys.stdout.write("@@DTX " + kind + " " + json.dumps(obj, default=str) + "\n")
    sys.stdout.flush()


LIVE = {}


def _live():
    # speakeasy's current run: API calls, instructions and the last API (best effort, read-only)
    try:
        r = LIVE["se"].emu.curr_run
        STATE["calls"], STATE["instructions"] = r.num_apis, r.instr_cnt
        ev = getattr(r, "events", None) or []
        if ev:
            last = ev[-1]
            STATE["last"] = str(getattr(last, "api_name", None) or (last.get("api_name") if isinstance(last, dict) else ""))[:120]
    except Exception:  # noqa: BLE001, S110
        pass


def ticker():
    while True:
        time.sleep(2)
        if "se" in LIVE:
            _live()
        emit("progress", dict(STATE, elapsed=round(time.time() - T0, 1)))


def run_speakeasy():
    import speakeasy
    from speakeasy.config import get_default_config_dict
    conf = get_default_config_dict()
    conf["limits"].update(per_run_time=CFG["timeout"], total_time=CFG["timeout"], api_calls=CFG["max_api_calls"],
                          api_loop_calls=CFG["max_api_calls"], instructions=0)
    se = LIVE["se"] = speakeasy.Speakeasy(config=conf, exit_event=STOP)
    STATE["phase"] = "running"
    if CFG["kind"] == "pe":
        mod = se.load_module(data=SAMPLE, filename=CFG["name"])
        se.run_module(mod)
    else:
        addr = se.load_shellcode(data=SAMPLE, arch=CFG.get("arch") or "x86", filename=CFG["name"])
        se.run_shellcode(addr)
    STATE["phase"] = "collecting"
    report = json.loads(se.get_json_report())
    files = se.create_file_archive() or b""
    return {"tool": "speakeasy", "report": report, "dropped_zip_b64": __import__("base64").b64encode(files).decode()}


ROOTFS = {(62, 2): "x8664_linux", (3, 1): "x86_linux", (40, 1): "arm_linux", (183, 2): "arm64_linux",
          (8, 1): "mips32el_linux"}


def run_qiling():
    import logging
    import os
    import tempfile

    from qiling import Qiling
    from qiling.const import QL_VERBOSE
    key = (int.from_bytes(SAMPLE[18:20], "little"), SAMPLE[4])
    if key not in ROOTFS:
        raise RuntimeError(f"ELF architecture not supported by the Qiling rootfs: e_machine {key[0]} class {key[1]}")
    work = tempfile.mkdtemp(prefix="dtx-")
    path = os.path.join(work, CFG["name"] or "sample")
    with open(path, "wb") as f:
        f.write(SAMPLE)
    os.chmod(path, 0o500)
    lines = []

    class Keep(logging.Handler):
        def emit(self, record):
            if len(lines) < CFG["max_api_calls"]:
                lines.append(record.getMessage())
                STATE["last"] = lines[-1][:120]
                STATE["calls"] = len(lines)
    ql = Qiling([path], "/opt/dtx/qiling-rootfs/" + ROOTFS[key], verbose=QL_VERBOSE.DEFAULT)
    ql.log.addHandler(Keep())
    STOPPERS.append(ql.emu_stop)
    STATE["phase"] = "running"
    try:
        ql.run(timeout=int(CFG["timeout"] * 1_000_000))
    except Exception as e:  # noqa: BLE001
        lines.append(f"emulation stopped: {e!r}")
    return {"tool": "qiling", "rootfs": ROOTFS[key], "syscalls": lines}


threading.Thread(target=ticker, daemon=True).start()
try:
    out = run_qiling() if CFG["kind"] == "elf" else run_speakeasy()
    out["elapsed"] = round(time.time() - T0, 1)
    out["stopped"] = STOP.is_set()
    emit("result", out)
except Exception as e:  # noqa: BLE001
    import traceback
    emit("error", {"error": repr(e), "trace": traceback.format_exc()[-4000:]})

import sys,tempfile,zipfile
from pathlib import Path
R=Path(__file__).resolve().parent.parent; sys.path[:0]=[str(R),str(R/"scripts")]
import setup_portable_python as sp
from docutracex.parsers import vipermonkey as vm
print(sp.install_vipermonkey(),flush=True)
S=Path(tempfile.mkdtemp())
with zipfile.ZipFile(R/"samples/samples.zip") as z: z.extractall(S,pwd=b"infected")
for minutes in (5,12):
    vm.EMULATION_MINUTES=minutes; vm.PROCESS_TIMEOUT=(minutes+3)*60
    p=next(S.rglob("sample_env_piped_loader.vbs")); r=vm.analyze(p,Path(tempfile.mkdtemp())); t=r.get("tool") or {}
    print("@@@@",minutes,len(r["actions"]),r["status"],r.get("step_note"),r.get("error"),t.get("duration_s"))
    print(str(t.get("output"))[-2500:]); print(str(t.get("stderr"))[-1500:],flush=True)
    if r["actions"]: break

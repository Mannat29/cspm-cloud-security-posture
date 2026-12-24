"""One command, one terminal:  python run.py"""
import os, sys, time, json, threading, subprocess, webbrowser, urllib.request, psutil
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
os.chdir(ROOT)
os.environ.setdefault("CSPM_FIXTURE_MODE", "true")

_fixture_flag = os.environ.get("CSPM_FIXTURE_MODE", "true").lower()
_IS_REAL_MODE = _fixture_flag in ("0", "false", "no", "off")

if _IS_REAL_MODE:
    # Use a separate DB for real mode so fixture and real scans never mix
    os.environ.setdefault("CSPM_DB_URL", "sqlite:///cspm_real.db")
    # Print masked account and region at startup
    try:
        import boto3
        _profile = os.environ.get("AWS_PROFILE")
        _region = os.environ.get("AWS_DEFAULT_REGION") or os.environ.get("AWS_REGION") or "ap-southeast-2"
        _sess = boto3.Session(profile_name=_profile, region_name=_region)
        _acct = str(_sess.client("sts").get_caller_identity().get("Account", ""))
        _masked = f"••••{_acct[-4:]}" if len(_acct) >= 4 else "••••????"
        print(f"Real mode: Live AWS {_masked} · {_region}", flush=True)
    except Exception as _e:
        print(f"Real mode: could not resolve account ({_e})", flush=True)

def free_port(port: int = 8000) -> None:
    current_pid = os.getpid()
    try:
        for conn in psutil.net_connections(kind="inet"):
            if conn.laddr and conn.laddr.port == port and conn.pid and conn.pid != current_pid:
                try:
                    p = psutil.Process(conn.pid)
                    p.kill()
                    p.wait(timeout=3)
                except Exception:
                    pass
    except Exception:
        pass
    time.sleep(1)

free_port(8000)

import uvicorn
from fastapi.staticfiles import StaticFiles
from cspm.api.app import app

site = ROOT / "website"
app.mount("/site", StaticFiles(directory=site, html=True), name="site")
app.mount("/", StaticFiles(directory=site, html=True), name="root")

URL = "http://127.0.0.1:8000"
config = uvicorn.Config(app, host="127.0.0.1", port=8000, log_level="warning")
server = uvicorn.Server(config)
server_thread = threading.Thread(target=server.run, daemon=True)
server_thread.start()

def scans():
    with urllib.request.urlopen(URL + "/scans?mode=demo", timeout=3) as r:
        d = json.loads(r.read())
    return d if isinstance(d, list) else next((v for v in d.values() if isinstance(v, list)), [])

for _ in range(60):
    try:
        empty = len(scans()) == 0
        break
    except Exception:
        time.sleep(0.5)
else:
    sys.exit("Backend did not start. Run: python -c \"import cspm.api.app\" to see the error.")

if empty and not _IS_REAL_MODE:
    print("Seeding demo scans...", flush=True)
    subprocess.run([sys.executable, "scripts/demo.py"], check=False)

print(f"\nCSPM running at {URL}   (Ctrl+C to stop)", flush=True)
try:
    webbrowser.open(URL)
except Exception:
    pass

try:
    while server_thread.is_alive():
        time.sleep(1)
except (KeyboardInterrupt, SystemExit):
    server.should_exit = True

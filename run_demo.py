"""Start all the apps and open the guide in the browser. Press Ctrl+C to stop."""
import json
import os
import subprocess
import sys
import time
import webbrowser
from pathlib import Path

APPS = [
    ("Demo guide", 5005, ["certsys.demo", "--data", "data/demo"]),
    ("Registrar", 5001, ["certsys.registrar", "--data", "data/registrar"]),
    ("Graduate", 5002, ["certsys.holder", "--data", "data/graduate"]),
    ("Acme", 5003, ["certsys.verifier", "--data", "data/acme"]),
    ("Globex", 5004, ["certsys.verifier", "--data", "data/globex",
                      "--id", "globex", "--name", "Globex University"]),
]

links = [[label, f"http://127.0.0.1:{port}/"] for label, port, _ in APPS]
links.append(["Attacker", "http://127.0.0.1:5005/attacker"])
environment = {**os.environ, "CERTSYS_APPS": json.dumps(links)}
Path("data").mkdir(exist_ok=True)
log = open("data/log.txt", "w")
processes = [
    subprocess.Popen([sys.executable, "-m", *args, "--port", str(port)], env=environment,
                     stdout=log, stderr=log)
    for _, port, args in APPS
]
time.sleep(3)
if any(process.poll() is not None for process in processes):
    print("An app could not start. Is the demo already running in another window?")
    print("The details are in data/log.txt.")
else:
    print("The demo is running. Keep this window open, and press Ctrl+C here to stop it.")
    print(f"If your browser didn't open, go to {links[0][1]}", flush=True)
    webbrowser.open(links[0][1])
    try:
        for process in processes:
            process.wait()
    except KeyboardInterrupt:
        pass
for process in processes:
    process.terminate()

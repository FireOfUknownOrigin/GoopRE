#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

LOAD_MALWARE=1
[ "${1:-}" = "--no-malware" ] && LOAD_MALWARE=0

if ! docker image inspect goopre-sandbox >/dev/null 2>&1; then
  echo "== building sandbox image (first run only; downloads Ghidra, jadx, angr... ~10 min)"
  docker build -t goopre-sandbox sandbox/
fi

echo "== starting container goop-vm (no network)"
docker rm -f goop-vm >/dev/null 2>&1 || true
docker run -d --name goop-vm --hostname goop-vm \
  --network none \
  --security-opt no-new-privileges \
  --memory 6g --pids-limit 1024 \
  goopre-sandbox >/dev/null

echo "== loading samples"
docker cp samples/ctf goop-vm:/samples/ctf
docker cp samples/manifest.json goop-vm:/samples/manifest.json

if [ "$LOAD_MALWARE" = 1 ] && [ -d MALWARE/historical ]; then
  docker cp MALWARE/historical goop-vm:/samples/historical
elif [ "$LOAD_MALWARE" = 1 ] && [ -f MALWARE.zip ]; then
  docker cp MALWARE.zip goop-vm:/tmp/MALWARE.zip
  docker exec -u root goop-vm sh -c 'cd /tmp && 7z x -pinfected -y MALWARE.zip >/dev/null \
    && cp -r MALWARE/historical /samples/ && rm -rf /tmp/MALWARE /tmp/MALWARE.zip'
fi

docker exec -u root goop-vm python3 -c '
import json, os; p="/samples/manifest.json"; m=json.load(open(p))
keep=[s for s in m if os.path.isfile("/samples/" + s["path"])]
json.dump(keep, open(p, "w"), indent=2)
mal=[s["label"] for s in keep if s["mode"] == "historical"]
n=sum(s["mode"] == "ctf" for s in keep); print("   CTF challenges: %s" % (n if n else "none (see CTF-SAMPLES.txt)"))
print("   malware samples: %s" % (", ".join(mal) if mal else "none (see MALWARE-SAMPLES.txt)"))'

docker exec -u root goop-vm sh -c 'install -d -m 770 /samples/upload /samples/sherlock \
  && chown -R root:goop /samples \
  && find /samples -type d ! -path /samples/upload -exec chmod 750 {} + \
  && find /samples -type f -exec chmod 640 {} + && chmod 770 /samples/upload'

echo "== checks"
docker exec -u goop goop-vm sh -c 'printf "user: "; whoami
printf "network: "; (timeout 5 getent hosts example.com >/dev/null && echo "REACHABLE (unexpected!)") || echo "none (good)"
printf "samples: "; find /samples -name "*.zip" | wc -l
printf "ghidra: "; test -x /opt/ghidra/support/analyzeHeadless && echo ok
printf "radare2: "; r2 -v | head -1'
echo "== sandbox ready. Start the UI with:  python3 server.py   then open http://127.0.0.1:8765/"

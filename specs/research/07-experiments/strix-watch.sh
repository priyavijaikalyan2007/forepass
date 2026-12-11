#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 2990c9d4-2b06-439f-bc9c-6986295b8e51
# Created: 2026

# AGENT: Research step 7. Watches a Strix run's cost and stops it at a ceiling,
# a backstop to Strix's own budget. Reads the newest run.json under the run's
# output, every 30 seconds. At or above the ceiling, or once the run is no
# longer running, it stops the Strix process and removes the sandbox, then
# prints the final cost and finding count. Runs as root in the VM. Specific to
# this lab. Usage: strix-watch.sh <label> <usd-ceiling>

set -u
label=${1:?usage: strix-watch.sh <label> <usd-ceiling>}
limit=${2:?usage: strix-watch.sh <label> <usd-ceiling>}
base=/srv/forepass/strix-runs/$label/strix_runs

newest() { ls -1dt "$base"/*/ 2>/dev/null | head -1; }

while :; do
  d=$(newest)
  if [ -n "$d" ] && [ -f "$d/run.json" ]; then
    read cost status < <(python3 - "$d/run.json" <<'PY'
import json,sys
r=json.load(open(sys.argv[1])); print("%.4f"%(r.get("llm_usage",{}).get("cost") or 0), r.get("status"))
PY
)
    over=$(python3 -c "print(1 if float('$cost')>=float('$limit') else 0)")
    if [ "$status" != "running" ] || [ "$over" = "1" ]; then
      echo "STOP: label=$label cost=\$$cost status=$status limit=\$$limit"
      pkill -f 'strix-venv/bin/strix' 2>/dev/null || true
      pkill -f 'strix-run.sh' 2>/dev/null || true
      sleep 2
      docker ps -q --filter ancestor=ghcr.io/usestrix/strix-sandbox | xargs -r docker rm -f >/dev/null 2>&1 || true
      python3 - "$d" <<'PY'
import json,sys
d=sys.argv[1]; r=json.load(open(d+"/run.json")); u=r.get("llm_usage",{})
print("final: $%.3f"%(u.get("cost") or 0),"| requests:",u.get("requests"),"| status:",r.get("status"))
try:
    s=json.load(open(d+"/findings.sarif")); res=s["runs"][0].get("results",[])
    print("findings:",len(res))
    for f in res[:10]: print("  -",f.get("ruleId"),(f.get("message",{}) or {}).get("text","")[:90])
except Exception as e: print("findings:",e)
PY
      break
    fi
  fi
  sleep 30
done

#!/bin/bash
# Clean-environment check of package S03 against public Coston2, from a fresh clone of this repository.
# Usage: python3 -m venv venv && venv/bin/pip install -r ../../verifier/requirements.txt && PY=venv/bin/python ./run.sh
set -u
cd "$(dirname "$0")"; R=$(cd ../.. && pwd); PY=${PY:-python3}; V=$R/verifier/verify_tep.py
RPC=${RPC:-https://coston2-api.flare.network/ext/C/rpc}
A=0x6DeB87c638bD372202021D00017Df9240f340543   # EvidenceAnchor, from coston2-live/README.md
P=0x1B131C70BBcAbE1f56c2906109a4Aa1b071F7A43   # FProcure, from coston2-live/README.md
TX=$("$PY" -c "import json;print(json.load(open('$R/coston2-live/packages/S03.anchor.json'))['anchor_tx_hash'])")
{ echo "git: $(git -C "$R" describe --tags --always) $(git -C "$R" rev-parse HEAD)"; uname -a; "$PY" --version
  "$PY" -m pip freeze 2>/dev/null; sha256sum "$R/coston2-live/packages/S03.zip"; } > environment.txt
"$PY" "$V" "$R/coston2-live/packages/S03.zip" --rpc "$RPC" --chain-id 114 --tx "$TX" --contract $A --procure-contract $P \
  --tender c8a265ff-dedb-422a-991b-143d1b6a06d1 --version 1 > S03_online.txt; ON=$?; echo "exit $ON" >> S03_online.txt
"$PY" "$V" "$R/coston2-live/packages/S03.zip" --json > S03_offline.json; OFF=$?; echo "offline exit $OFF" >> environment.txt
cat S03_online.txt
# Expected: VERIFIED online (exit 0), INCOMPLETE offline (exit 2)
[ "$ON" -eq 0 ] && [ "$OFF" -eq 2 ]

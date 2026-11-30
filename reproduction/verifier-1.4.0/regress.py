"""Re-runs the round-2 and Coston2 packages with the current verifier and
compares every step status with the v1.2.0 re-run in verifier/rerun/.
offline: all 37 packages, no ledger. online: the 23 Coston2 packages against
public Coston2. negative: two signature cases on Coston2 S03 (step 12 keyId)."""
import sys, json, glob, os, time, io, zipfile, hashlib, pathlib
R = str(pathlib.Path(__file__).resolve().parents[2]); sys.path.insert(0, R + "/verifier")
import verify_tep as v

def run(zb, m=None):
    for attempt in range(4):
        if m is None: return v.verify(zb)[1]
        dg, res = v.verify(zb, m["rpc_url"], 114, m["anchor_contract_address"], m["anchor_tx_hash"], m["tender_uuid"], m["package_version"], m["procure_contract"])
        if not any("RPC unavailable" in r["detail"] for r in res): return res
        time.sleep(60)
    return res

def rebuild(zb, edit):
    z = zipfile.ZipFile(io.BytesIO(zb)); files = {n: z.read(n) for n in z.namelist()}
    bids = json.loads(files["bids.json"]); edit(bids)
    files["bids.json"] = json.dumps(bids, sort_keys=True, indent=2).encode()
    man = json.loads(files["manifest.json"])
    for f in man["files"]:
        if f["name"] in files: f["sha256"] = "0x" + hashlib.sha256(files[f["name"]]).hexdigest()
    files["manifest.json"] = json.dumps(man, sort_keys=True, indent=2).encode()
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as out:
        for n in sorted(files): out.writestr(zipfile.ZipInfo(n, (2024, 1, 1, 0, 0, 0)), files[n])
    return buf.getvalue()

mode = sys.argv[1]; out = {}
if mode == "negative":
    zp = f"{R}/coston2-live/packages/S03.zip"; zb = open(zp, "rb").read(); m = json.load(open(zp[:-4] + ".anchor.json"))
    def unsign(b): del b[0]["commit_signature"]
    def swap(b): b[0]["commit_signature"], b[1]["commit_signature"] = b[1]["commit_signature"], b[0]["commit_signature"]
    for name, edit in [("N1 signature removed from one bid, manifest rewritten", unsign),
                       ("N2 signatures swapped between two vendors, manifest rewritten", swap)]:
        res = run(rebuild(zb, edit), m)
        out[name] = {"result": v.overall(res), "steps": {r["step"]: r["status"] for r in res}, "failed_detail": {r["step"]: r["detail"] for r in res if r["status"] == "failed"}}
        print(name, out[name]["result"], {s: st for s, st in out[name]["steps"].items() if st != "passed"}, flush=True)
else:
    prev = json.load(open(f"{R}/verifier/rerun/rerun_{mode}.json"))
    for d in (["round2", "coston2-live"] if mode == "offline" else ["coston2-live"]):
        for z in sorted(glob.glob(f"{R}/{d}/packages/*.zip")):
            k = f"{d}/{os.path.basename(z)}"; zb = open(z, "rb").read()
            res = run(zb) if mode == "offline" else run(zb, json.load(open(z[:-4] + ".anchor.json")))
            steps = {str(r["step"]): r["status"] for r in res}
            out[k] = {"result": v.overall(res), "steps": steps, "same_as_v1.2.0": steps == prev[k]["steps"] and v.overall(res) == prev[k]["result"],
                      "detail": {r["step"]: r["detail"] for r in res if r["step"] in (8, 12, 13) or r["status"] != "passed"}}
            print(k, out[k]["result"], out[k]["same_as_v1.2.0"], flush=True)
    print("unchanged vs v1.2.0:", sum(x["same_as_v1.2.0"] for x in out.values()), "of", len(out))
json.dump(out, open(f"{R}/reproduction/verifier-1.4.0/{mode}.json", "w"), indent=1)

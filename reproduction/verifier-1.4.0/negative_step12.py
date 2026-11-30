"""Step 12 on Coston2 S03 with two signature edits: one signature removed, and
signatures swapped between two vendors. lifecycle_check is called directly with
the anchor block as the upper bound, so the run isolates the passkey-ID check
(a full verify of an edited package also fails steps 10-11 and scans to the
chain tip)."""
import sys, json, io, zipfile, hashlib
import pathlib
R = str(pathlib.Path(__file__).resolve().parents[2]); sys.path.insert(0, R + "/verifier")
import verify_tep as v
zp=f"{R}/coston2-live/packages/S03.zip"; zb=open(zp,"rb").read(); m=json.load(open(zp[:-4]+".anchor.json"))
z=zipfile.ZipFile(io.BytesIO(zb)); t=json.loads(z.read("tender.json")); bids=json.loads(z.read("bids.json")); ev=json.loads(z.read("events.json")); pk=json.loads(z.read("passkeys.json"))
import copy
def unsign(b): del b[0]["commit_signature"]
def swap(b): b[0]["commit_signature"], b[1]["commit_signature"] = b[1]["commit_signature"], b[0]["commit_signature"]
out={}
for name, edit in [("unmodified", lambda b: None), ("N1 signature removed from one bid", unsign), ("N2 signatures swapped between two vendors", swap)]:
    b=copy.deepcopy(bids); edit(b)
    ok, detail = v.lifecycle_check(m["rpc_url"], m["procure_contract"].lower(), t, b, ev, 30, None, m["anchor_block_number"], pk)
    out[name]={"step12": "passed" if ok else "failed", "detail": detail}
    print(name, out[name]["step12"], detail[:200], flush=True)
json.dump(out, open(f"{R}/reproduction/verifier-1.4.0/negative_step12.json","w"), indent=1)

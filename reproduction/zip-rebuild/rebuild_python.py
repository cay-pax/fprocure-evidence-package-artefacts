"""Same rebuild as rebuild.js with Python's zipfile (sorted names, 2024-01-01 00:00, DEFLATE level 9)."""
import hashlib, io, json, pathlib, sys, zipfile, zlib

ROOT = pathlib.Path(__file__).resolve().parents[2]
out = {}
for d in ['round2', 'coston2-live']:
    for z in sorted((ROOT / d / 'packages').glob('*.zip')):
        orig = z.read_bytes()
        src = zipfile.ZipFile(io.BytesIO(orig))
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, 'w', zipfile.ZIP_DEFLATED, compresslevel=9) as dst:
            for n in sorted(src.namelist()):
                dst.writestr(zipfile.ZipInfo(n, (2024, 1, 1, 0, 0, 0)), src.read(n),
                             compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
        out[f'{d}/{z.name}'] = hashlib.sha256(orig).digest() == hashlib.sha256(buf.getvalue()).digest()
n = sum(out.values())
print(f'python {sys.version.split()[0]} zlib {zlib.ZLIB_RUNTIME_VERSION}: {n} of {len(out)} byte-identical')
json.dump(out, open(pathlib.Path(__file__).with_name('results_python.json'), 'w'), indent=1)

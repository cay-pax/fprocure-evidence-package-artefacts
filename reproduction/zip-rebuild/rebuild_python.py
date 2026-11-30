"""Rebuild each archive with Python's zipfile (sorted names, 2024-01-01 00:00, DEFLATE level 9).

Reports three things per archive: whether the compressed entry data equals the original, whether
the whole archive is byte-identical with zipfile's default header fields, and whether it is
byte-identical after setting the header fields JSZip writes (version needed 1.0, host system
MS-DOS, external attributes 0).
"""
import hashlib, io, json, pathlib, struct, sys, zipfile, zlib

ROOT = pathlib.Path(__file__).resolve().parents[2]


def build(src):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w', zipfile.ZIP_DEFLATED, compresslevel=9) as dst:
        for n in sorted(src.namelist()):
            info = zipfile.ZipInfo(n, (2024, 1, 1, 0, 0, 0))
            info.create_system = 0
            dst.writestr(info, src.read(n), compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
    return bytearray(buf.getvalue())


def with_jszip_headers(b):
    b = bytearray(b)
    count, size, start = struct.unpack('<HII', b[-12:-2])
    p = start
    for _ in range(count):
        assert b[p:p + 4] == b'PK\x01\x02'
        struct.pack_into('<H', b, p + 6, 10)            # version needed to extract
        struct.pack_into('<I', b, p + 38, 0)            # external attributes
        local, = struct.unpack('<I', b[p + 42:p + 46])
        struct.pack_into('<H', b, local + 4, 10)        # local header: version needed
        n, e, c = struct.unpack('<HHH', b[p + 28:p + 34])
        p += 46 + n + e + c
    return bytes(b)


def entry_data(b):
    z = zipfile.ZipFile(io.BytesIO(b))
    out = []
    for i in z.infolist():
        n, e = struct.unpack('<HH', b[i.header_offset + 26:i.header_offset + 30])
        s = i.header_offset + 30 + n + e
        out.append(b[s:s + i.compress_size])
    return out


out = {}
for d in ['round2', 'coston2-live']:
    for z in sorted((ROOT / d / 'packages').glob('*.zip')):
        orig = z.read_bytes()
        new = bytes(build(zipfile.ZipFile(io.BytesIO(orig))))
        sha = lambda x: hashlib.sha256(x).digest()
        out[f'{d}/{z.name}'] = {
            'compressed_data_identical': entry_data(orig) == entry_data(new),
            'archive_identical_default_headers': sha(orig) == sha(new),
            'archive_identical_jszip_headers': sha(orig) == sha(with_jszip_headers(new)),
        }
print(f'python {sys.version.split()[0]} zlib {zlib.ZLIB_RUNTIME_VERSION}, {len(out)} archives:')
for k in ['compressed_data_identical', 'archive_identical_default_headers', 'archive_identical_jszip_headers']:
    print(f'  {k}: {sum(v[k] for v in out.values())}')
json.dump(out, open(pathlib.Path(__file__).with_name('results_python.json'), 'w'), indent=1)

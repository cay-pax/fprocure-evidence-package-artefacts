// Rebuild every round-2 and Coston2 live-run package from its own entries with JSZip
// (sorted entry names, fixed timestamp 2024-01-01T00:00:00Z, DEFLATE level 9) and compare bytes.
const JSZip = require('jszip'), fs = require('fs'), path = require('path'), crypto = require('crypto');
const root = path.resolve(__dirname, '..', '..');
const sha = b => crypto.createHash('sha256').update(b).digest('hex');
(async () => {
  const out = {};
  for (const dir of ['round2', 'coston2-live']) {
    const pk = path.join(root, dir, 'packages');
    for (const f of fs.readdirSync(pk).filter(f => f.endsWith('.zip')).sort()) {
      const orig = fs.readFileSync(path.join(pk, f));
      const src = await JSZip.loadAsync(orig), z = new JSZip();
      for (const n of Object.keys(src.files).sort())
        z.file(n, await src.files[n].async('string'), { date: new Date('2024-01-01T00:00:00Z') });
      const buf = await z.generateAsync({ type: 'nodebuffer', compression: 'DEFLATE', compressionOptions: { level: 9 } });
      out[`${dir}/${f}`] = sha(orig) === sha(buf);
    }
  }
  const n = Object.values(out).filter(Boolean).length;
  console.log(`jszip ${require('jszip/package.json').version}: ${n} of ${Object.keys(out).length} byte-identical`);
  fs.writeFileSync(path.join(__dirname, 'results_jszip.json'), JSON.stringify(out, null, 1) + '\n');
})();

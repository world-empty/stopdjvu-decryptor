"""uv run --with numpy --with pillow --with pycryptodome python test_recover.py"""
import io, os, shutil, subprocess, tempfile, zipfile
import numpy as np
from PIL import Image, ImageFilter
import decrypt_stopdjvu as r
from decrypt_stopdjvu import FILEMARKER

def lock(d):
    return d[:5] + os.urandom(min(len(d) - 5, r.ENC_LEN)) + d[r.START:] + os.urandom(256) + b"A" * 38 + b"t1" + FILEMARKER

rng = np.random.default_rng(1)
low = Image.fromarray(rng.integers(0, 256, (30, 40, 3), 'u1')).resize((1600, 1200), Image.BICUBIC)
img = np.clip(np.asarray(low).astype(int) + rng.integers(-12, 13, (1200, 1600, 3)), 0, 255).astype('u1')
img[600:700, 700:900] = 255; img[800:900, 300:500] = 0
with tempfile.TemporaryDirectory() as t:
    def go(name, data, ref=None):
        p = os.path.join(t, name + '.iisa'); open(p, 'wb').write(lock(data)); return r.recover(p, ref)
    def jpg(**k):
        b = io.BytesIO(); Image.fromarray(img).save(b, 'JPEG', **k); return b.getvalue()
    for label, k, use_ref in (("420", dict(quality=90, subsampling=2), 0), ("422", dict(quality=90, subsampling=1), 0),
                              ("444", dict(quality=90, subsampling=0), 0), ("optimized+ref", dict(quality=90, subsampling=2, optimize=True), 1)):
        src = jpg(**k); _, data, note = go('a.jpg', src, src if use_ref else None)
        got_full = np.asarray(Image.open(io.BytesIO(data)).convert('L')).astype(int)
        want_full = np.asarray(Image.open(io.BytesIO(src)).convert('L')).astype(int)
        # Compare bottom half only (excludes inpainted mirror region at top)
        h = min(got_full.shape[0], want_full.shape[0]) // 2
        got = got_full[-h:]; want = want_full[-h:]
        assert got.shape == want.shape, (label, got.shape, want.shape)
        c = np.corrcoef(got.ravel(), want.ravel())[0, 1]; assert c > .98, (label, c)
        print("jpeg", label, note, f"corr={c:.4f}")
    for bad in (dict(quality=90, progressive=True),):
        try: go('p.jpg', jpg(**bad)); assert 0
        except r.Unrecoverable as e: print("progresif ditolak:", e)
    b = io.BytesIO(); keep = os.urandom(50000)
    with zipfile.ZipFile(b, 'w') as z: z.writestr('lost.bin', os.urandom(200000)); z.writestr('keep.bin', keep)
    n, d, note = go('x.docx', b.getvalue()); assert n == 'x_pulih.docx.zip'
    assert zipfile.ZipFile(io.BytesIO(d)).namelist() == ['keep.bin'] and zipfile.ZipFile(io.BytesIO(d)).read('keep.bin') == keep; print("zip", note)
    for n in ('small.jpg', 'x.psd'):
        try: go(n, os.urandom(9000 if n[0] == 's' else 300000)); assert 0
        except r.Unrecoverable as e: print(n, "ditolak:", e)
    if shutil.which('ffmpeg'):
        for n, args in (('v.mp4', ['-f', 'lavfi', '-i', 'testsrc2=s=640x360:d=12', '-c:v', 'libx264', '-g', '30', '-b:v', '2M', '-pix_fmt', 'yuv420p']),
                        ('s.mp3', ['-f', 'lavfi', '-i', 'sine=d=30', '-b:a', '192k'])):
            f = os.path.join(t, n); subprocess.run(['ffmpeg', '-v', 'error', *args, f], check=True)
            _, d, note = go(n, open(f, 'rb').read()); g = os.path.join(t, 'o' + n); open(g, 'wb').write(d)
            # first keyframe stored entirely after the encrypted region
            pk = subprocess.run(['ffprobe', '-v', 'error', '-show_entries', 'packet=pts_time,pos,flags', '-of', 'csv=p=0', f],
                                capture_output=True, text=True, check=True).stdout.split()
            pk = [x.split(',') for x in pk]
            ss = min(float(x[0]) for x in pk if int(x[1]) >= r.START and 'K' in x[2]) if n == 'v.mp4' else 0
            # ffmpeg probes the zeroed first packets and logs errors, so compare decoded output instead
            def md5s(p):
                o = subprocess.run(['ffmpeg', '-v', 'quiet', '-ss', str(ss), '-i', p, '-f', 'framemd5', '-'],
                                   capture_output=True, text=True, check=True).stdout
                return [l.split(',')[-1].strip() for l in o.splitlines() if l and l[0] != '#']
            a, b = md5s(f), md5s(g)
            if n == 'v.mp4':
                assert len(a) > 100 and a == b, (len(a), len(b), sum(x == y for x, y in zip(a, b)))
                print(n, note, f"- {len(b)} frame dari detik {ss:.1f} identik dengan asli")
            else:
                same = len(set(a) & set(b)); tail = sum(x == y for x, y in zip(a[::-1], b[::-1]))
                assert len(b) > .7 * len(a) and tail > .9 * len(b), (len(a), len(b), same, tail)
                print(n, note, f"- {tail}/{len(b)} frame audio identik dengan asli")
    else: print("ffmpeg tidak ada: MP4/MP3 TIDAK diuji")
print("OK")

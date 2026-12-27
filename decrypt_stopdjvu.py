#!/usr/bin/env python3
# /// script
# dependencies = ["numpy", "pillow", "pycryptodome"]
# ///
"""
STOP/Djvu Ransomware Decryptor & Recovery Tool
===============================================
Two modes:

  1. DECRYPT (with key) — full recovery, identical to original
     python decrypt_stopdjvu.py foto.jpg.iisa --key key.xml
     python decrypt_stopdjvu.py folder/ output/ --key key.xml

  2. RECOVER (without key) — partial recovery, ~88-96% of content
     python decrypt_stopdjvu.py foto.jpg.iisa --recover
     python decrypt_stopdjvu.py folder/ output/ --recover
     python decrypt_stopdjvu.py folder/ output/ --recover --ref foto_normal.jpg

Supported recovery formats: JPEG, MP4/MOV, MP3, ZIP/DOCX/XLSX/PPTX.
The first ~150 KB is encrypted; the rest is saved as-is.
JPEG: missing top rows filled with mirror-reflect inpainting.
--ref: a normal JPEG from the same camera improves color accuracy.
File asli tidak pernah diubah.

Requirements: pip install pycryptodome numpy pillow
Or: uv run decrypt_stopdjvu.py ...
"""

import sys
import os
import re
import io
import json
import base64
import argparse
import zipfile

import numpy as np
from PIL import Image, ImageFilter

try:
    from Crypto.PublicKey import RSA
    from Crypto.Cipher import PKCS1_OAEP, Salsa20
    from Crypto.Hash import SHA1
except ImportError as _e:
    print(f"[!] Missing dependency: {_e}")
    print("    Run: pip install pycryptodome")
    sys.exit(1)

if sys.platform == 'win32':
    try:
        sys.stdout.reconfigure(encoding='utf-8', errors='replace')
    except AttributeError:
        pass

# ── STOP/Djvu file structure constants ───────────────────────────────────────

SALT_LEN        = 5
ENC_LEN         = 153600
FOOTER_LEN      = 334
ID_OFFSET       = -78
ID_LEN          = 40
RSA_OFFSET      = -334
RSA_LEN         = 256
MIN_SIZE        = FOOTER_LEN + SALT_LEN
FILEMARKER_OFFSET = -38
FILEMARKER      = b'{36A698B9-D67C-4E07-BE82-0EC5B14B4DF5}'
START           = SALT_LEN + ENC_LEN

KNOWN_EXTENSIONS = {
    '.iisa', '.djvu', '.stop', '.peet', '.domn', '.karl', '.nesa', '.gero',
    '.boot', '.noos', '.kuus', '.reco', '.btos', '.reha', '.meds', '.kvag',
    '.npsg', '.topi', '.cosd', '.ioqa', '.ygkz', '.qlkm', '.coos', '.orkf',
    '.oori', '.oopu', '.ooii', '.mmvb', '.maak', '.fatp', '.repp', '.nobu',
    '.rigj', '.robm', '.reptm', '.tirp', '.darj', '.dewd', '.pahd', '.cdmx',
}


class Unrecoverable(Exception):
    pass


# ── Helper functions ─────────────────────────────────────────────────────────

def check_filemarker(filepath):
    try:
        if os.path.getsize(filepath) < MIN_SIZE:
            return False
        with open(filepath, 'rb') as f:
            f.seek(FILEMARKER_OFFSET, 2)
            return f.read(len(FILEMARKER)) == FILEMARKER
    except Exception:
        return False


def get_personal_id(filepath):
    try:
        if os.path.getsize(filepath) < MIN_SIZE:
            return None
    except OSError:
        return None
    try:
        with open(filepath, 'rb') as f:
            f.seek(ID_OFFSET, 2)
            raw = f.read(ID_LEN)
        pid = raw.decode('ascii')
        if pid.isalnum() and len(pid) == ID_LEN:
            return pid
    except Exception:
        pass
    return None


def load_private_key(path):
    with open(path, encoding='utf-8-sig') as f:
        text = f.read().strip()
    if text.startswith('-----BEGIN'):
        key = RSA.import_key(text)
        if not key.has_private():
            raise ValueError("this is a public key, a private key is required")
        return key
    if text[:1] in ('{', '['):
        data = json.loads(text)
        items = data if isinstance(data, list) else [data]
        text = next((i['key'] for i in items if '<D>' in i.get('key', '')), '')

    def extract(tag):
        m = re.search(f'<{tag}>(.*?)</{tag}>', text, re.DOTALL)
        if not m:
            raise ValueError(f"no <{tag}> found, a private key is required")
        return int.from_bytes(base64.b64decode(m.group(1).strip()), 'big')

    return RSA.construct((extract('Modulus'), extract('Exponent'), extract('D')))


def decrypt_rsa_block(filepath, rsa_key):
    try:
        with open(filepath, 'rb') as f:
            f.seek(RSA_OFFSET, 2)
            enc_block = f.read(RSA_LEN)
        cipher = PKCS1_OAEP.new(rsa_key, hashAlgo=SHA1)
        decrypted = cipher.decrypt(enc_block)
        uuid_str = decrypted.rstrip(b'\x00').decode('ascii')
        if not re.match(r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$', uuid_str):
            return None
        return uuid_str
    except Exception:
        return None


def get_output_path(filepath, input_base=None, output_base=None):
    base = filepath
    for ext in KNOWN_EXTENSIONS:
        if base.lower().endswith(ext):
            base = base[:-len(ext)]
            break
    else:
        base = filepath + ".decrypted"
    if input_base and output_base:
        rel  = os.path.relpath(base, input_base)
        base = os.path.join(output_base, rel)
    return base


def _do_decrypt(filepath, output_path, uuid_str):
    if len(uuid_str) < 32:
        return False, f"UUID too short ({len(uuid_str)} characters)"
    salsa_key   = uuid_str[:32].encode('ascii')
    salsa_nonce = uuid_str[:8].encode('ascii')
    try:
        with open(filepath, 'rb') as f:
            filesize = f.seek(0, 2)
            f.seek(0)
            salt = f.read(SALT_LEN)
            content_len = max(0, filesize - FOOTER_LEN - SALT_LEN)
            enc_len     = min(ENC_LEN, content_len)
            f.seek(SALT_LEN)
            enc_data  = f.read(enc_len)
            rest_data = f.read(content_len - enc_len)
    except Exception as e:
        return False, f"Failed to read file: {e}"
    cipher    = Salsa20.new(key=salsa_key, nonce=salsa_nonce)
    decrypted = cipher.encrypt(enc_data)
    try:
        out_dir = os.path.dirname(os.path.abspath(output_path))
        if out_dir:
            os.makedirs(out_dir, exist_ok=True)
        with open(output_path, 'wb') as f:
            f.write(salt)
            f.write(decrypted)
            f.write(rest_data)
    except Exception as e:
        if os.path.exists(output_path):
            os.remove(output_path)
        return False, f"Failed to write output: {e}"
    size = os.path.getsize(output_path)
    return True, f"{size:,} bytes"


# ── Decrypt: single file ────────────────────────────────────────────────────

def decrypt_file(filepath, output_path=None, rsa_key=None):
    if output_path is None:
        output_path = get_output_path(filepath)
    print(f"[*] File input : {filepath}")
    print(f"[*] File output: {output_path}")
    if os.path.abspath(output_path) == os.path.abspath(filepath):
        print("[-] Output path is the same as input.")
        return False
    has_marker = check_filemarker(filepath)
    print(f"[*] STOP/Djvu marker: {'found' if has_marker else 'NOT found'}")
    personal_id = get_personal_id(filepath)
    if not personal_id:
        print("[-] Failed to read Personal ID. File too small or corrupted.")
        return False
    print(f"[*] Personal ID: {personal_id}")
    if rsa_key is None:
        print("[-] No private key given. Use --key with the key matching this Personal ID.")
        return False
    uuid_str = decrypt_rsa_block(filepath, rsa_key)
    if not uuid_str:
        print("[-] Failed to decrypt RSA block: key does not match this file.")
        return False
    print(f"[+] Decrypted UUID: {uuid_str}")
    print(f"[*] Salsa20 key  : {uuid_str[:32]}")
    print(f"[*] Salsa20 nonce: {uuid_str[:8]}")
    ok, msg = _do_decrypt(filepath, output_path, uuid_str)
    if ok:
        print(f"[+] Success! File saved: {output_path} ({msg})")
    else:
        print(f"[-] {msg}")
    return ok


# ── Decrypt: batch folder ───────────────────────────────────────────────────

def scan_files(input_dir, filter_ext=None, exclude_dirs=None):
    excluded = {os.path.abspath(d) for d in (exclude_dirs or [])}
    targets = []
    for root, dirs, files in os.walk(input_dir):
        dirs[:] = sorted(
            d for d in dirs
            if os.path.abspath(os.path.join(root, d)) not in excluded
        )
        for fname in sorted(files):
            ext = os.path.splitext(fname)[1].lower()
            filepath = os.path.join(root, fname)
            if filter_ext:
                if ext == filter_ext.lower():
                    targets.append(filepath)
            elif ext in KNOWN_EXTENSIONS:
                targets.append(filepath)
            elif check_filemarker(filepath):
                targets.append(filepath)
    return targets


def decrypt_folder(input_dir, output_dir, filter_ext=None, overwrite=False, quiet=False, rsa_key=None):
    print(f"[*] Folder input : {input_dir}")
    print(f"[*] Folder output: {output_dir}")
    if filter_ext:
        print(f"[*] Extension filter: {filter_ext}")
    if overwrite:
        print("[*] Overwrite mode: existing output files will be replaced")
    print()
    files = scan_files(input_dir, filter_ext, exclude_dirs=[output_dir])
    if not files:
        print("[-] No encrypted files found.")
        return 0
    total = len(files)
    print(f"[*] Found {total} encrypted file(s).")
    if not quiet:
        print(); print("-" * 60)
    ok_count = skip_count = fail_count = 0
    fail_list = []

    def log(msg):
        if not quiet:
            print(msg)

    for i, filepath in enumerate(files, 1):
        rel = os.path.relpath(filepath, input_dir)
        log(f"[{i}/{total}] {rel}")
        personal_id = get_personal_id(filepath)
        if not personal_id:
            msg = "Failed to read Personal ID"
            log(f"  [-] {msg}"); fail_count += 1; fail_list.append((rel, msg)); continue
        log(f"  [*] Personal ID: {personal_id}")
        if rsa_key is None:
            msg = f"No private key given (Personal ID: {personal_id})"
            log(f"  [-] {msg}"); fail_count += 1; fail_list.append((rel, msg)); continue
        uuid_str = decrypt_rsa_block(filepath, rsa_key)
        if not uuid_str:
            msg = f"Key does not match this file (Personal ID: {personal_id})"
            log(f"  [-] {msg}"); fail_count += 1; fail_list.append((rel, msg)); continue
        output_path = get_output_path(filepath, input_dir, output_dir)
        if os.path.exists(output_path) and not overwrite:
            log(f"  [~] Skipped - already exists (use --overwrite)"); skip_count += 1; continue
        ok, msg = _do_decrypt(filepath, output_path, uuid_str)
        if ok:
            log(f"  [+] Success → {os.path.relpath(output_path, output_dir)} ({msg})"); ok_count += 1
        else:
            log(f"  [-] Failed: {msg}"); fail_count += 1; fail_list.append((rel, msg))

    print()
    print("=" * 60)
    print(f"DONE - Total: {total} | OK: {ok_count} | Skipped: {skip_count} | Failed: {fail_count}")
    if fail_list:
        print("\nFailed files:")
        for fname, reason in fail_list:
            print(f"  - {fname}: {reason}")
    print("=" * 60)
    return fail_count


# ── Recovery (no key): JPEG helpers ─────────────────────────────────────────

def _parse_jpeg_header(h):
    p, huff, quant = 2, {}, {}
    while True:
        m, L = h[p + 1], int.from_bytes(h[p + 2:p + 4], 'big')
        seg = h[p + 4:p + 2 + L]
        if m == 0xC4:
            while seg:
                cnt, n = seg[1:17], sum(seg[1:17])
                huff[seg[0]] = (cnt, seg[17:17 + n]); seg = seg[17 + n:]
        elif m == 0xDB:
            while seg:
                wide = seg[0] >> 4
                quant[seg[0] & 15] = int.from_bytes(seg[1:3], 'big') if wide else seg[1]
                seg = seg[1 + 64 * (wide + 1):]
        elif m == 0xC0:
            comps = [(seg[7 + 3 * i] >> 4, seg[7 + 3 * i] & 15) for i in range(seg[5])]
        elif m in (0xC1, 0xC2):
            raise Unrecoverable("foto --ref bukan JPEG baseline")
        elif m == 0xDD and any(seg):
            raise Unrecoverable("JPEG dengan restart marker belum didukung")
        p += 2 + L
        if m == 0xDA:
            break
    if len(comps) != 3 or set(huff) != {0, 1, 16, 17}:
        raise Unrecoverable("foto --ref harus JPEG berwarna biasa")
    return h[:p], comps[0], quant, huff


def _make_jpeg_header(quality, sub):
    b = io.BytesIO()
    Image.new('RGB', (64, 64)).save(b, 'JPEG', quality=quality, subsampling=sub)
    return b.getvalue()


def _huffman_lut(cnt, vals):
    t, code, k = [-1] * 65536, 0, 0
    for l, n in enumerate(cnt, 1):
        for _ in range(n):
            a = code << (16 - l)
            t[a:a + (1 << (16 - l))] = [l << 8 | vals[k]] * (1 << (16 - l))
            code += 1; k += 1
        code <<= 1
    return t


def _jpeg_decode(peek, nbits, tabs, nluma):
    plan = [(tabs[0], tabs[16])] * nluma + [(tabs[1], tabs[17])] * 2
    p, starts, dcs = 0, [], []
    while p < nbits - 7:
        q, row, bad = p, [], False
        for dc, ac in plan:
            t = dc[peek[q]] if q < nbits else -1
            if t < 0:
                bad = True; break
            q += t >> 8; s = t & 255
            v = peek[q] >> (16 - s) if s and q < nbits else 0
            row.append(v if not s or v >> (s - 1) else v - (1 << s) + 1)
            q += s; k = 1
            while k < 64:
                t = ac[peek[q]] if q < nbits else -1
                if t < 0:
                    bad = True; break
                rs = t & 255; q += (t >> 8) + (rs & 15)
                if rs == 0:
                    break
                k += (rs >> 4) + 1
                if k > 64:
                    bad = True; break
            if bad:
                break
        if bad or q > nbits:
            p = max(q, p + 1) if q < nbits else p + 1
            if nbits - p < nbits // 2:
                return [], [], p
            starts, dcs = [], []
            continue
        starts.append(p); dcs.append(row); p = q
    return starts, dcs, p


def _dc_code(tab, v):
    cnt, vals = tab
    s, code, k = abs(v).bit_length(), 0, 0
    for l, n in enumerate(cnt, 1):
        for _ in range(n):
            if vals[k] == s:
                return format(code, f'0{l}b') + (format(v if v > 0 else v + (1 << s) - 1, f'0{s}b') if s else '')
            code += 1; k += 1
        code <<= 1
    raise Unrecoverable("nilai DC di luar tabel Huffman")


def _recover_jpeg(rest, ref=None):
    eoi = rest.find(b'\xff\xd9')
    scan = rest[:eoi] if eoi >= 0 else rest
    if re.search(rb'\xff[\xd0-\xd7]', scan):
        raise Unrecoverable("JPEG dengan restart marker belum didukung")
    if re.search(rb'\xff[\xc0-\xfe]', scan):
        raise Unrecoverable("JPEG progresif atau ada data lain di tengah; belum didukung")
    raw = np.frombuffer(scan.replace(b'\xff\x00', b'\xff'), 'u1')
    nbits = len(raw) * 8
    if nbits < 8000:
        raise Unrecoverable("sisa data terlalu sedikit")
    x = np.concatenate([raw, np.full(4, 255, 'u1')]).astype('u4')
    w24 = x[:-2] << 16 | x[1:-1] << 8 | x[2:]
    peek = memoryview(np.stack([(w24 >> (8 - i)) & 0xFFFF for i in range(8)], 1).astype('u2').ravel())

    best = None
    for h in ([ref] if ref else [_make_jpeg_header(87, s) for s in (2, 1, 0)]):
        hdr, (sh, sv), quant, huff = _parse_jpeg_header(h)
        st, dc, end = _jpeg_decode(peek, nbits, {k: _huffman_lut(*v) for k, v in huff.items()}, sh * sv)
        if st and (best is None or nbits - st[0] > nbits - best[0][0]):
            best = st, dc, end, hdr, sh, sv, quant, huff
    if best is None:
        raise Unrecoverable("tabel Huffman tidak cocok; coba --ref foto normal dari HP yang sama")
    st, dc, end, hdr, sh, sv, quant, huff = best
    nl, n = sh * sv, len(st)
    dc = np.array(dc)
    Y = dc[:, :nl].ravel().cumsum().reshape(n, nl)
    C = dc[:, nl:].cumsum(0)
    feat = np.column_stack([Y.mean(1), C])
    widths = range(8, min(1200, n // 3))
    if not widths:
        raise Unrecoverable("sisa gambar terlalu sedikit")
    w = min(widths, key=lambda i: np.abs(feat[i:] - feat[:-i]).mean(0).sum())
    f = n % w
    Y, C, rows = Y[f:], C[f:], n // w

    if not ref:
        span = max(1, int(Y.max() - Y.min()))
        for q in range(95, 74, -1):
            h2 = _parse_jpeg_header(_make_jpeg_header(q, {(2, 2): 2, (2, 1): 1, (1, 1): 0}[(sh, sv)]))
            if h2[2][0] * span > 2060:
                break
            hdr = h2[0]
    offY = -int(round((int(Y.max()) + int(Y.min())) / 2))
    bright = Y.max(1) >= np.percentile(Y, 99.7)
    offC = -np.median(C[bright], 0).astype(int)

    sof = hdr.index(b'\xff\xc0')
    hdr = (hdr[:sof + 5] + (rows * 8 * sv).to_bytes(2, 'big') + (w * 8 * sh).to_bytes(2, 'big') + hdr[sof + 9:])
    bits = np.unpackbits(raw)
    first = np.array(list(Y[0] + offY) + list(C[0] + offC))
    plan = [0] * nl + [1, 1]
    old_dc = dc[f]
    ac_t = {i: _huffman_lut(*huff[16 + i]) for i in (0, 1)}
    out, p = '', st[f]
    for i, t in enumerate(plan):
        prev = 0 if i == 0 or i >= nl else first[i - 1]
        out += _dc_code(huff[t], int(first[i] - prev))
        p += len(_dc_code(huff[t], int(old_dc[i])))
        a, k = p, 1
        while k < 64:
            rs = ac_t[t][peek[p]]
            p += (rs >> 8) + (rs & 15); k += ((rs & 255) >> 4) + 1
            if rs & 255 == 0:
                break
        out += ''.join(map(str, bits[a:p]))
    full = np.concatenate([np.frombuffer(out.encode(), 'u1') - 48, bits[p:end]])
    full = np.concatenate([full, np.ones(-len(full) % 8, 'u1')])
    data = hdr + np.packbits(full).tobytes().replace(b'\xff', b'\xff\x00') + b'\xff\xd9'
    img = Image.open(io.BytesIO(data)); img.load()

    # Inpaint missing top via mirror-reflect, using common aspect ratios to estimate original height
    w_px, h_base = w * 8 * sh, rows * 8 * sv
    best_h = h_base
    for ratio in ((4, 3), (3, 2), (16, 9), (1, 1), (3, 4), (2, 3), (9, 16)):
        cand = round(w_px * ratio[1] / ratio[0] / (8 * sv)) * 8 * sv
        if cand > h_base and (best_h == h_base or cand < best_h):
            best_h = cand
    missing = best_h - h_base if best_h > h_base else 0
    if missing > 0:
        arr = np.asarray(img)
        missing = min(missing, arr.shape[0])
        reflected = arr[:missing][::-1].copy()
        blend = min(64, missing, arr.shape[0])
        for ri in range(blend):
            alpha = (ri / blend) ** 0.5
            idx = missing - blend + ri
            reflected[idx] = (reflected[idx].astype(float) * (1 - alpha) + arr[0].astype(float) * alpha).astype('u1')
        inp = Image.fromarray(reflected).filter(ImageFilter.GaussianBlur(radius=3))
        full_img = Image.fromarray(np.concatenate([np.asarray(inp), arr]))
        buf = io.BytesIO(); full_img.save(buf, 'JPEG', quality=95); data = buf.getvalue()
        h_px = full_img.size[1]
    else:
        h_px = h_base
    pct = round(h_base / h_px * 100) if h_px else 0
    return data, f"{w_px}x{h_px} px, {pct}% data asli" + (", atas diisi cerminan" if missing else "") + ("" if ref else ", warna perkiraan")


# ── Recovery (no key): other formats ────────────────────────────────────────

def _recover_mp4(body):
    for m in re.finditer(b'moov', body[START:]):
        p = START + m.start() - 4
        size = int.from_bytes(body[p:p + 4], 'big')
        if p >= START and body[p + 8:p + 16][4:] == b'mvhd' and p + size <= len(body):
            break
    else:
        raise Unrecoverable("indeks video (moov) ikut terenkripsi; perlu kunci")
    ftyp = b'\0\0\0\x18ftypisom\0\0\x02\0isommp42'
    head = ftyp + b'\0\0\0\x01mdat' + (p - len(ftyp)).to_bytes(8, 'big')
    return head + bytes(START - len(head)) + body[START:], "detik-detik awal rusak/hilang"


def _mp3_frame(b, p):
    if p + 4 > len(b) or b[p] != 255 or b[p + 1] & 0xE6 != 0xE2:
        return 0
    ver, br, sr = b[p + 1] >> 3 & 3, b[p + 2] >> 4, b[p + 2] >> 2 & 3
    if ver == 1 or br in (0, 15) or sr == 3:
        return 0
    v1 = ver == 3
    kb = ([0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320] if v1 else
          [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160])[br]
    hz = [44100, 48000, 32000][sr] >> {3: 0, 2: 1, 0: 2}[ver]
    return (144 if v1 else 72) * kb * 1000 // hz + (b[p + 2] >> 1 & 1)


def _recover_mp3(rest):
    for p in range(min(len(rest), 20000)):
        q = p
        for _ in range(5):
            n = _mp3_frame(rest, q)
            if not n:
                break
            q += n
        else:
            return rest[p:], "bagian awal lagu hilang"
    raise Unrecoverable("frame MP3 tidak ditemukan")


def _recover_zip(body):
    out, ok, lost = io.BytesIO(), 0, []
    with zipfile.ZipFile(io.BytesIO(body)) as src, zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED) as dst:
        for i in src.infolist():
            if i.is_dir():
                continue
            try:
                data = src.read(i)
            except Exception:
                lost.append(i.filename); continue
            dst.writestr(i.filename, data); ok += 1
    if not ok:
        raise Unrecoverable("semua isi arsip ada di bagian terenkripsi")
    return out.getvalue(), f"{ok} isi selamat, {len(lost)} hilang" + (f": {', '.join(lost[:5])}" if lost else "")


def recover(path, ref=None):
    """Partial recovery without key. -> (output name, data, note)"""
    if not check_filemarker(path):
        raise Unrecoverable("bukan file STOP/Djvu")
    with open(path, 'rb') as f:
        body = f.read()[:-FOOTER_LEN]
    if len(body) <= START:
        raise Unrecoverable("file di bawah ~150 KB, seluruhnya terenkripsi; perlu kunci")
    name = os.path.splitext(os.path.basename(path))[0]
    stem, ext = os.path.splitext(name)
    e = ext.lower()
    if e in ('.jpg', '.jpeg'):
        data, note = _recover_jpeg(body[START:], ref)
    elif e in ('.mp4', '.mov', '.m4v', '.m4a', '.3gp'):
        data, note = _recover_mp4(body)
    elif e == '.mp3':
        data, note = _recover_mp3(body[START:])
    elif zipfile.is_zipfile(io.BytesIO(body)):
        data, note = _recover_zip(body)
        ext += '' if e == '.zip' else '.zip'
    else:
        raise Unrecoverable(f"jenis {ext or 'ini'} belum bisa tanpa kunci")
    return f"{stem}_pulih{ext}", data, note


def recover_folder(input_path, output_dir, ref=None):
    """Run partial recovery on a file or folder."""
    if os.path.isdir(input_path):
        base = input_path
        files = [os.path.join(r, f) for r, _, fs in os.walk(input_path) for f in sorted(fs)]
        files = [f for f in files if check_filemarker(f)]
    else:
        base = os.path.dirname(os.path.abspath(input_path))
        files = [input_path]
    if not files:
        print("[-] No STOP/Djvu encrypted files found.")
        return 1
    ok = 0
    for f in files:
        rel = os.path.relpath(f, base)
        try:
            name, data, note = recover(f, ref)
            dst = os.path.join(output_dir, os.path.dirname(rel), name)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            with open(dst, 'xb') as o:
                o.write(data)
            ok += 1; print(f"[+] {rel} -> {dst} ({note})")
        except FileExistsError:
            print(f"[~] {rel}: hasil sudah ada, dilewati")
        except Unrecoverable as e:
            print(f"[-] {rel}: {e}")
        except Exception as e:
            print(f"[-] {rel}: gagal ({type(e).__name__}: {e})")
    print(f"Selesai: {ok} dari {len(files)} file dipulihkan sebagian. Simpan file asli.")
    return 0 if files and ok == len(files) else 1


# ── Entry point ─────────────────────────────────────────────────────────────

if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="STOP/Djvu Decryptor & Recovery Tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__
    )
    parser.add_argument("input",
                        help="encrypted file (.iisa etc.) or folder")
    parser.add_argument("output", nargs="?", default=None,
                        help="output file or folder (optional)")
    parser.add_argument("--key", metavar="FILE", default=None,
                        help="RSA private key: .NET XML, Emsisoft JSON, or PEM (full decrypt)")
    parser.add_argument("--recover", action="store_true",
                        help="partial recovery without key (JPEG/MP4/MP3/ZIP)")
    parser.add_argument("--ref", metavar="FILE", default=None,
                        help="normal JPEG from same camera (better colors, with --recover)")
    parser.add_argument("--extension", metavar="EXT", default=None,
                        help="folder mode: filter by extension, e.g. .iisa")
    parser.add_argument("--overwrite", action="store_true",
                        help="folder mode: overwrite existing output files")
    parser.add_argument("--quiet", "-q", action="store_true",
                        help="folder mode: suppress per-file output")

    args = parser.parse_args()
    target = args.input

    if args.recover:
        # --- Recovery mode (no key) ---
        ref = open(args.ref, 'rb').read() if args.ref else None
        base = target if os.path.isdir(target) else os.path.dirname(os.path.abspath(target))
        out = os.path.abspath(args.output or base)
        sys.exit(recover_folder(target, out, ref))

    # --- Decrypt mode (with key) ---
    rsa_key = None
    if args.key:
        try:
            rsa_key = load_private_key(args.key)
        except (OSError, ValueError, KeyError) as e:
            parser.error(f"cannot load key {args.key}: {e}")

    if os.path.isfile(target):
        success = decrypt_file(target, args.output, rsa_key)
        sys.exit(0 if success else 1)
    elif os.path.isdir(target):
        input_dir  = os.path.abspath(target)
        output_dir = os.path.abspath(args.output) if args.output else os.path.join(input_dir, "decrypted")
        if output_dir == input_dir:
            print("[-] Output folder must not be the same as input folder.")
            sys.exit(1)
        filter_ext = args.extension
        if filter_ext and not filter_ext.startswith('.'):
            filter_ext = '.' + filter_ext
        fail_count = decrypt_folder(input_dir, output_dir, filter_ext, args.overwrite, args.quiet, rsa_key)
        sys.exit(0 if fail_count == 0 else 1)
    else:
        print(f"[-] Not found: {target}")
        sys.exit(1)

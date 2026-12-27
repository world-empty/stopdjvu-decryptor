#!/usr/bin/env python3
"""
STOP/Djvu Ransomware Decryptor (Offline Key Variant)
=====================================================
For files encrypted with extensions .iisa, .djvu, .stop, etc.
Only works if the Personal ID ends with 't1' (offline key).

Usage:
    # Single file
    python decrypt_stopdjvu.py photo.jpg.iisa
    python decrypt_stopdjvu.py photo.jpg.iisa output/photo.jpg

    # Folder (batch) - recursive, preserves subfolder structure
    python decrypt_stopdjvu.py infected_folder/
    python decrypt_stopdjvu.py infected_folder/ recovered_folder/
    python decrypt_stopdjvu.py infected_folder/ recovered_folder/ --extension .iisa
    python decrypt_stopdjvu.py infected_folder/ recovered_folder/ --overwrite
    python decrypt_stopdjvu.py infected_folder/ recovered_folder/ --quiet

Requirements:
    pip install pycryptodome requests

Tested on: Windows, macOS, Linux (Python 3.6+)
"""

import sys
import os
import re
import base64
import argparse

try:
    import requests
    from Crypto.PublicKey import RSA
    from Crypto.Cipher import PKCS1_OAEP, Salsa20
    from Crypto.Hash import SHA1
except ImportError as _e:
    print(f"[!] Missing dependency: {_e}")
    print("    Run: pip install pycryptodome requests")
    sys.exit(1)

# Windows: set stdout to UTF-8 so unicode characters don't crash
if sys.platform == 'win32':
    try:
        sys.stdout.reconfigure(encoding='utf-8', errors='replace')
    except AttributeError:
        pass  # Python < 3.7 fallback

# STOP/Djvu file structure constants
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

EMSISOFT_API = "https://decrypter.emsisoft.com/keys/stopdjvu/{}"

KNOWN_EXTENSIONS = {
    '.iisa', '.djvu', '.stop', '.peet', '.domn', '.karl', '.nesa', '.gero',
    '.boot', '.noos', '.kuus', '.reco', '.btos', '.reha', '.meds', '.kvag',
    '.npsg', '.topi', '.cosd', '.ioqa', '.ygkz', '.qlkm', '.coos', '.orkf',
    '.oori', '.oopu', '.ooii', '.mmvb', '.maak', '.fatp', '.repp', '.nobu',
    '.rigj', '.robm', '.reptm', '.tirp', '.darj', '.dewd', '.pahd', '.cdmx',
}

# Cache to avoid repeated API queries for the same Personal ID
_rsa_key_cache  = {}   # personal_id → xml string
_rsa_obj_cache  = {}   # personal_id → RSA key object
_uuid_cache     = {}   # personal_id → uuid string
_api_failed_ids = set() # personal_ids confirmed not in Emsisoft API


# ── Helper functions ──────────────────────────────────────────────────────────

def check_filemarker(filepath):
    """Check if the STOP/Djvu file marker is present at offset -38."""
    try:
        if os.path.getsize(filepath) < MIN_SIZE:
            return False
        with open(filepath, 'rb') as f:
            f.seek(FILEMARKER_OFFSET, 2)
            return f.read(len(FILEMARKER)) == FILEMARKER
    except Exception:
        return False


def get_personal_id(filepath):
    """Extract the 40-character Personal ID from the file footer."""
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


def is_offline_key(personal_id):
    return personal_id.endswith('t1')


def fetch_rsa_private_key(personal_id, prefix="  "):
    """Fetch RSA private key from Emsisoft API (with cache)."""
    if personal_id in _rsa_key_cache:
        return _rsa_key_cache[personal_id]
    if personal_id in _api_failed_ids:
        print(f"{prefix}[-] RSA key not in Emsisoft API (cached result, skipping request).")
        return None
    try:
        url = EMSISOFT_API.format(personal_id)
        resp = requests.get(url, timeout=20)
        resp.raise_for_status()
        data = resp.json()
        for item in (data if isinstance(data, list) else [data]):
            key_xml = item.get('key', '')
            if '<D>' in key_xml:
                _rsa_key_cache[personal_id] = key_xml
                return key_xml
    except requests.exceptions.ConnectionError:
        print(f"{prefix}[-] Cannot connect to Emsisoft API. Check internet connection.")
        return None
    except requests.exceptions.Timeout:
        print(f"{prefix}[-] Connection to Emsisoft API timed out.")
        return None
    except requests.exceptions.HTTPError as e:
        print(f"{prefix}[-] Emsisoft API error: {e}")
    except Exception as e:
        print(f"{prefix}[-] Error fetching RSA key: {e}")
    _api_failed_ids.add(personal_id)
    return None


def xml_to_rsa_key(personal_id, xml):
    """Convert .NET RSA XML to RSA key object (with cache)."""
    if personal_id in _rsa_obj_cache:
        return _rsa_obj_cache[personal_id]

    def extract(tag):
        m = re.search(f'<{tag}>(.*?)</{tag}>', xml, re.DOTALL)
        if not m:
            return None
        return int.from_bytes(base64.b64decode(m.group(1).strip()), 'big')

    n, e, d = extract('Modulus'), extract('Exponent'), extract('D')
    p, q    = extract('P'), extract('Q')
    if None in (n, e, d):
        return None
    key = RSA.construct((n, e, d, p, q)) if None not in (p, q) else RSA.construct((n, e, d))
    _rsa_obj_cache[personal_id] = key
    return key


def decrypt_rsa_block(filepath, personal_id, rsa_key):
    """Decrypt the 256-byte RSA-OAEP block → UUID string (with cache)."""
    if personal_id in _uuid_cache:
        return _uuid_cache[personal_id]
    try:
        with open(filepath, 'rb') as f:
            f.seek(RSA_OFFSET, 2)
            enc_block = f.read(RSA_LEN)
        cipher = PKCS1_OAEP.new(rsa_key, hashAlgo=SHA1)
        decrypted = cipher.decrypt(enc_block)
        uuid_str = decrypted.rstrip(b'\x00').decode('ascii')
        if not re.match(r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$', uuid_str):
            return None
        _uuid_cache[personal_id] = uuid_str
        return uuid_str
    except Exception:
        return None


def get_output_path(filepath, input_base=None, output_base=None):
    """Determine output path by stripping the ransomware extension."""
    # Strip ransomware extension
    base = filepath
    for ext in KNOWN_EXTENSIONS:
        if base.lower().endswith(ext):
            base = base[:-len(ext)]
            break
    else:
        base = filepath + ".decrypted"

    # Batch mode: relocate to output_base preserving folder structure
    if input_base and output_base:
        rel  = os.path.relpath(base, input_base)
        base = os.path.join(output_base, rel)

    return base


def _do_decrypt(filepath, output_path, personal_id, rsa_key, uuid_str):
    """Perform Salsa20 decryption and write output file. Return (ok, message)."""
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


# ── Mode: satu file ───────────────────────────────────────────────────────────

def decrypt_file(filepath, output_path=None):
    if output_path is None:
        output_path = get_output_path(filepath)

    print(f"[*] File input : {filepath}")
    print(f"[*] File output: {output_path}")

    if os.path.abspath(output_path) == os.path.abspath(filepath):
        print("[-] Output path is the same as input.")
        return False

    has_marker = check_filemarker(filepath)
    print(f"[*] STOP/Djvu marker: {'found' if has_marker else 'NOT found (footer may be missing or different variant)'}")

    personal_id = get_personal_id(filepath)
    if not personal_id:
        print("[-] Failed to read Personal ID. File too small or corrupted.")
        return False
    print(f"[*] Personal ID: {personal_id}")

    if not is_offline_key(personal_id):
        print("[-] ONLINE key -cannot decrypt offline.")
        return False
    print("[+] Offline key detected (ends with 't1') - decryption possible!")

    print("[*] Fetching RSA key from Emsisoft API...")
    key_xml = fetch_rsa_private_key(personal_id, prefix="")
    if not key_xml:
        print("[-] RSA private key not found in Emsisoft API.")
        return False
    print("[+] RSA private key found.")

    rsa_key = xml_to_rsa_key(personal_id, key_xml)
    if rsa_key is None:
        print("[-] Failed to process RSA key.")
        return False

    uuid_str = decrypt_rsa_block(filepath, personal_id, rsa_key)
    if not uuid_str:
        print("[-] Failed to decrypt RSA block.")
        return False
    print(f"[+] Decrypted UUID: {uuid_str}")
    print(f"[*] Salsa20 key  : {uuid_str[:32]}")
    print(f"[*] Salsa20 nonce: {uuid_str[:8]}")

    ok, msg = _do_decrypt(filepath, output_path, personal_id, rsa_key, uuid_str)
    if ok:
        print(f"[+] Success! File saved: {output_path} ({msg})")
    else:
        print(f"[-] {msg}")
    return ok


# ── Mode: batch folder ────────────────────────────────────────────────────────

def scan_files(input_dir, filter_ext=None, exclude_dirs=None):
    """Collect all encrypted files recursively."""
    excluded = {os.path.abspath(d) for d in (exclude_dirs or [])}
    targets = []
    for root, dirs, files in os.walk(input_dir):
        # Prune excluded directories so os.walk doesn't recurse into them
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
                # Unknown extension but has STOP/Djvu binary marker
                targets.append(filepath)
    return targets


def decrypt_folder(input_dir, output_dir, filter_ext=None, overwrite=False, quiet=False):
    print(f"[*] Folder input : {input_dir}")
    print(f"[*] Folder output: {output_dir}")
    if filter_ext:
        print(f"[*] Extension filter: {filter_ext}")
    else:
        print("[*] Auto-detect: known extensions + STOP/Djvu binary marker (for unknown extensions)")
    if overwrite:
        print("[*] Overwrite mode: existing output files will be replaced")
    if quiet:
        print("[*] Quiet mode: only summary will be shown")
    print()

    files = scan_files(input_dir, filter_ext, exclude_dirs=[output_dir])
    if not files:
        print("[-] No encrypted files found.")
        return 0

    total = len(files)
    print(f"[*] Found {total} encrypted file(s).")
    if not quiet:
        print()
        print("-" * 60)

    ok_count = skip_count = fail_count = 0
    fail_list = []

    def log(msg):
        if not quiet:
            print(msg)

    for i, filepath in enumerate(files, 1):
        rel = os.path.relpath(filepath, input_dir)
        log(f"[{i}/{total}] {rel}")

        # Personal ID
        personal_id = get_personal_id(filepath)
        if not personal_id:
            msg = "Failed to read Personal ID"
            log(f"  [-] {msg}")
            fail_count += 1
            fail_list.append((rel, msg))
            continue

        if not is_offline_key(personal_id):
            log(f"  [~] Skipped -online key (cannot decrypt offline)")
            skip_count += 1
            continue

        # RSA key (from cache or API)
        if personal_id not in _rsa_obj_cache:
            log(f"  [*] Fetching RSA key from Emsisoft API...")
            key_xml = fetch_rsa_private_key(personal_id)
            if not key_xml:
                msg = "RSA key not found in Emsisoft API"
                log(f"  [-] {msg}")
                fail_count += 1
                fail_list.append((rel, msg))
                continue
            rsa_key = xml_to_rsa_key(personal_id, key_xml)
            if rsa_key is None:
                msg = "Failed to process RSA key"
                log(f"  [-] {msg}")
                fail_count += 1
                fail_list.append((rel, msg))
                continue
        else:
            rsa_key = _rsa_obj_cache[personal_id]

        # UUID
        uuid_str = decrypt_rsa_block(filepath, personal_id, rsa_key)
        if not uuid_str:
            msg = "Failed to decrypt RSA block"
            log(f"  [-] {msg}")
            fail_count += 1
            fail_list.append((rel, msg))
            continue

        # Output path
        output_path = get_output_path(filepath, input_dir, output_dir)

        if os.path.exists(output_path) and not overwrite:
            log(f"  [~] Skipped -already exists (use --overwrite to replace)")
            skip_count += 1
            continue

        # Decrypt
        ok, msg = _do_decrypt(filepath, output_path, personal_id, rsa_key, uuid_str)
        if ok:
            out_rel = os.path.relpath(output_path, output_dir)
            log(f"  [+] Success → {out_rel} ({msg})")
            ok_count += 1
        else:
            log(f"  [-] Failed: {msg}")
            fail_count += 1
            fail_list.append((rel, msg))

    if not quiet:
        print()
    print("=" * 60)
    print(f"DONE - Total: {total} file(s)")
    print(f"  [+] Succeeded: {ok_count}")
    print(f"  [~] Skipped  : {skip_count}")
    print(f"  [-] Failed   : {fail_count}")
    if fail_list:
        print("\nFailed files:")
        for fname, reason in fail_list:
            print(f"  - {fname}: {reason}")
    print("=" * 60)
    return fail_count


# ── Entry point ───────────────────────────────────────────────────────────────

if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="STOP/Djvu Decryptor -supports single file or folder (batch)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__
    )
    parser.add_argument("input",
                        help=".iisa file (or folder containing encrypted files)")
    parser.add_argument("output", nargs="?", default=None,
                        help="Output file or folder (optional)")
    parser.add_argument("--extension", metavar="EXT", default=None,
                        help="Folder mode only: filter by extension, e.g. .iisa")
    parser.add_argument("--overwrite", action="store_true",
                        help="Folder mode only: overwrite existing output files")
    parser.add_argument("--quiet", "-q", action="store_true",
                        help="Folder mode only: suppress per-file output, show summary only")

    args = parser.parse_args()
    target = args.input

    if os.path.isfile(target):
        # Mode satu file
        success = decrypt_file(target, args.output)
        sys.exit(0 if success else 1)

    elif os.path.isdir(target):
        # Mode batch folder
        input_dir  = os.path.abspath(target)
        output_dir = os.path.abspath(args.output) if args.output else os.path.join(input_dir, "decrypted")

        if output_dir == input_dir:
            print("[-] Output folder must not be the same as input folder.")
            sys.exit(1)

        filter_ext = args.extension
        if filter_ext and not filter_ext.startswith('.'):
            filter_ext = '.' + filter_ext

        fail_count = decrypt_folder(input_dir, output_dir, filter_ext, args.overwrite, args.quiet)
        sys.exit(0 if fail_count == 0 else 1)

    else:
        print(f"[-] Not found: {target}")
        sys.exit(1)

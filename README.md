# STOP/Djvu Ransomware Decryptor

A command-line tool to recover files encrypted by the STOP/Djvu ransomware family — **offline key variant only**.

---

## How It Works

STOP/Djvu uses two encryption modes:

| Key Type | Personal ID Ends With | Can Decrypt? |
|----------|-----------------------|--------------|
| **Offline** | `t1` | **Yes** — this tool handles it |
| Online | anything else | No — unique per-victim, not recoverable |

For offline-key victims, this tool:

1. Reads the 40-character **Personal ID** from the encrypted file's footer
2. Fetches the matching **RSA-2048 private key** from the [Emsisoft decryption API](https://decrypter.emsisoft.com)
3. Decrypts the **RSA-OAEP block** embedded in the file to extract the UUID
4. Derives the **Salsa20 key and nonce** from the UUID
5. Decrypts up to the first 150 KB of the file (only the encrypted portion), then writes the recovered file

Keys are cached in memory so batch runs avoid redundant API requests.

---

## Requirements

- Python 3.6+
- Internet access (to reach the Emsisoft key API)

Install dependencies:

```bash
pip install pycryptodome requests
```

---

## Usage

### Single File

```bash
# Auto-detect output filename (strips ransomware extension)
python decrypt_stopdjvu.py photo.jpg.iisa

# Specify output path
python decrypt_stopdjvu.py photo.jpg.iisa output/photo.jpg
```

### Batch Folder (Recursive)

```bash
# Decrypt all detected files; output saved to infected_folder/decrypted/
python decrypt_stopdjvu.py infected_folder/

# Specify output folder
python decrypt_stopdjvu.py infected_folder/ recovered_folder/

# Filter by specific extension
python decrypt_stopdjvu.py infected_folder/ recovered_folder/ --extension .iisa

# Overwrite existing output files
python decrypt_stopdjvu.py infected_folder/ recovered_folder/ --overwrite

# Suppress per-file output, show summary only
python decrypt_stopdjvu.py infected_folder/ recovered_folder/ --quiet
```

### Arguments

| Argument | Description |
|----------|-------------|
| `input` | Encrypted file or folder |
| `output` *(optional)* | Output file or folder. Defaults to stripping the ransomware extension (file mode) or `<input>/decrypted/` (folder mode) |
| `--extension EXT` | Folder mode: scan only files with the given extension (e.g. `.iisa`) |
| `--overwrite` | Folder mode: replace already-decrypted output files |
| `--quiet`, `-q` | Folder mode: print summary only, suppress per-file progress |

---

## Supported Extensions

The tool recognises the following STOP/Djvu extensions and will also detect unlisted variants via the binary file marker:

`.iisa` `.djvu` `.stop` `.peet` `.domn` `.karl` `.nesa` `.gero` `.boot` `.noos`
`.kuus` `.reco` `.btos` `.reha` `.meds` `.kvag` `.npsg` `.topi` `.cosd` `.ioqa`
`.ygkz` `.qlkm` `.coos` `.orkf` `.oori` `.oopu` `.ooii` `.mmvb` `.maak` `.fatp`
`.repp` `.nobu` `.rigj` `.robm` `.reptm` `.tirp` `.darj` `.dewd` `.pahd` `.cdmx`

---

## Output Examples

**Single file — success:**
```
[*] File input : photo.jpg.iisa
[*] File output: photo.jpg
[*] STOP/Djvu marker: found
[*] Personal ID: 6Qk2oExamplePersonalIDHere123456t1
[+] Offline key detected (ends with 't1') - decryption possible!
[*] Fetching RSA key from Emsisoft API...
[+] RSA private key found.
[+] Decrypted UUID: xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx
[+] Success! File saved: photo.jpg (2,048,000 bytes)
```

**Batch folder — summary:**
```
============================================================
DONE - Total: 47 file(s)
  [+] Succeeded: 43
  [~] Skipped  : 2
  [-] Failed   : 2
============================================================
```

---

## Limitations

- **Online-key files cannot be decrypted.** If your Personal ID does not end with `t1`, recovery is not possible with this tool.
- **Emsisoft API availability required.** The tool contacts `decrypter.emsisoft.com` to retrieve the private key. Without internet access or if the key is not in Emsisoft's database, decryption will fail.
- **Partial encryption.** STOP/Djvu only encrypts the first 150 KB of each file. Files are restored intact but are not "re-encrypted" — the original bytes up to that boundary are what get recovered.

---

## Compatibility

Tested on **Windows**, **macOS**, and **Linux** with Python 3.6 and above.

---

## Credits

RSA private keys are provided by [Emsisoft](https://www.emsisoft.com) via their public STOP/Djvu decryption API. This tool is a standalone client for that service.

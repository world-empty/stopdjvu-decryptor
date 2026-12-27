# STOP/Djvu Decryptor & Recovery Tool

Decrypt or partially recover files encrypted by [STOP/Djvu ransomware](https://en.wikipedia.org/wiki/STOP/Djvu_ransomware) (.iisa, .djvu, .stop, .peet, .domn, and [many more](https://id-ransomware.malwarehunterteam.com/identify.php)).

> **Note:** The Emsisoft key API (`decrypter.emsisoft.com`) is no longer available. This tool works **fully offline** — no internet connection needed.

## Two Modes

### 1. Full Decrypt (with private key)

If you have the RSA private key matching the Personal ID in your files, every file is restored **100% identical** to the original.

```bash
# Single file
python decrypt_stopdjvu.py photo.jpg.iisa --key key.xml

# Batch folder
python decrypt_stopdjvu.py infected_folder/ output/ --key key.xml
python decrypt_stopdjvu.py infected_folder/ output/ --key key.xml --extension .iisa --quiet
```

The key file can be **.NET XML** (`<RSAKeyValue>`), **Emsisoft JSON**, or **PEM** format.

Without `--key`, the script prints the Personal ID so you know which key you need.

### 2. Partial Recovery (without key)

STOP/Djvu only encrypts the **first ~150 KB** of each file. For files larger than that, most of the content is intact and can be recovered without any key.

```bash
# Single file
python decrypt_stopdjvu.py photo.jpg.iisa --recover

# Batch folder
python decrypt_stopdjvu.py infected_folder/ output/ --recover

# Better color accuracy for JPEGs (use a normal photo from the same camera)
python decrypt_stopdjvu.py infected_folder/ output/ --recover --ref normal_photo.jpg
```

**Supported formats:**

| Format | Recovery | Notes |
|--------|----------|-------|
| JPEG | ~88-96% | Missing top rows filled with mirror-reflect inpainting. `--ref` improves color accuracy. |
| MP4/MOV | ~95%+ | First few seconds lost. Video index (moov atom) must be at end of file. |
| MP3 | ~95%+ | Beginning of song lost. |
| ZIP/DOCX/XLSX/PPTX | Varies | Files whose data is past the encrypted region are extracted (CRC-verified). |

### How the Encryption Works

```
[5-byte salt] [Salsa20-encrypted first 150 KB] [plaintext rest] [256-byte RSA block] [Personal ID] [marker]
```

- A random UUID is generated per file
- The UUID is encrypted with RSA-2048 OAEP and stored in the footer
- `UUID[:32]` = Salsa20 key, `UUID[:8]` = nonce
- Only the first 153,600 bytes of content are encrypted
- **Without the RSA private key, the Salsa20 key cannot be recovered** — full decryption is mathematically impossible
- Recovery mode salvages the unencrypted portion (everything after the first 150 KB)

### Offline vs Online Keys

- **Offline key** (Personal ID ends with `t1`): The same RSA key pair is shared across all victims infected during a period without internet. If the key is known, all files with that ID can be decrypted.
- **Online key**: A unique RSA key pair per victim. Only the attacker's server had the private key.

## Install

```bash
pip install pycryptodome numpy pillow
```

Or use [uv](https://docs.astral.sh/uv/) (dependencies are declared inline):

```bash
uv run decrypt_stopdjvu.py photo.jpg.iisa --recover
```

## Usage

```
usage: decrypt_stopdjvu.py [-h] [--key FILE] [--recover] [--ref FILE]
                           [--extension EXT] [--overwrite] [--quiet]
                           input [output]

positional arguments:
  input            encrypted file (.iisa etc.) or folder
  output           output file or folder (optional)

options:
  --key FILE       RSA private key: .NET XML, Emsisoft JSON, or PEM
  --recover        partial recovery without key (JPEG/MP4/MP3/ZIP)
  --ref FILE       normal JPEG from same camera (better colors, with --recover)
  --extension EXT  folder mode: filter by extension
  --overwrite      folder mode: overwrite existing output files
  --quiet, -q      folder mode: suppress per-file output
```

## Tests

```bash
uv run --with numpy --with pillow --with pycryptodome python test_decrypt.py
uv run --with numpy --with pillow --with pycryptodome python test_recover.py
```

## Credits

- Original script: [world-empty/stopdjvu-decryptor](https://github.com/world-empty/stopdjvu-decryptor)
- STOP/Djvu file format research: [BleepingComputer](https://www.bleepingcomputer.com/news/security/stop-ransomware-installing-password-stealing-trojans-on-victims/), [Emsisoft](https://www.emsisoft.com/en/ransomware-decryption/stop-djvu/)

## License

MIT

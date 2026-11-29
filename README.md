# ZIP / PDF Password Recovery Tool

A desktop GUI (Tkinter) for recovering passwords on **your own** ZIP and PDF
files, using a dictionary (wordlist) attack or a brute-force attack.

> Use this only on files you own or are authorized to access. Brute-forcing
> other people's protected files without permission may be illegal.

## Setup

1. Make sure Python 3.8+ is installed.
2. Install the PDF dependency:
   ```
   pip install pypdf
   ```
3. (Optional) If your ZIPs use AES encryption (created by WinZip/7-Zip in
   "AES-256" mode rather than the classic "ZipCrypto" mode), also install:
   ```
   pip install pyzipper
   ```
   Without it, only classic ZipCrypto-encrypted ZIPs are supported.
4. On Linux, if `tkinter` isn't already available:
   ```
   sudo apt install python3-tk
   ```
   (On Windows and macOS, Tkinter is normally bundled with Python already.)

## Run

```
python3 password_recovery_tool.py
```

## How to use

1. **Browse** to your locked `.zip` or `.pdf` file.
2. Choose the attack mode:
   - **Dictionary**: point it at a text file with one candidate password per
     line (a sample `sample_wordlist.txt` is included to try it out).
   - **Brute-force**: choose which character sets to include (lowercase,
     uppercase, digits, symbols) and a min/max password length. This grows
     very fast — e.g. 6 lowercase letters is already ~309 million
     combinations — so start small (length 1-4) and widen only if needed.
3. Click **Start**. Progress, current guess, and elapsed candidates are
   shown live. **Stop** cancels an in-progress run.
4. If found, the password is shown in a popup and logged.

## Notes & limitations

- Brute-force attacks are CPU-bound and single-threaded in this version;
  for large search spaces this can take a long time. Try the dictionary
  attack with a large, targeted wordlist first.
- PDF support requires `pypdf` (or `PyPDF2` as a fallback).
- AES-encrypted ZIPs require the optional `pyzipper` package.

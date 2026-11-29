#!/usr/bin/env python3
"""
Password Recovery Tool for ZIP & PDF files (GUI)
==================================================

A Tkinter-based GUI tool to help recover passwords for YOUR OWN ZIP and PDF
files using a dictionary (wordlist) attack and/or a brute-force attack.

Intended use: recovering access to files you own or are authorized to
access (e.g. you forgot the password to your own backup/archive).
Do not use this tool on files you do not have permission to access.

Dependencies:
    - Python 3.8+
    - pypdf      (pip install pypdf)        -> for PDF support
    - tkinter    (usually bundled with Python; on Linux: sudo apt install python3-tk)

Standard library `zipfile` is used for ZIP support (no extra install needed
for traditional ZipCrypto-encrypted zips; AES-encrypted zips created by
tools like 7-Zip/WinZip's AES mode are NOT supported by zipfile and would
need `pyzipper` instead -- see the NOTE in try_zip_password()).

Run:
    python3 password_recovery_tool.py
"""

import itertools
import os
import queue
import string
import sys
import threading
import time
import tkinter as tk
import zipfile
from tkinter import filedialog, messagebox, ttk

# ---------------------------------------------------------------------------
# Optional PDF support
# ---------------------------------------------------------------------------
try:
    import pypdf
    PDF_BACKEND = "pypdf"
except ImportError:
    try:
        import PyPDF2 as pypdf  # fallback name
        PDF_BACKEND = "PyPDF2"
    except ImportError:
        pypdf = None
        PDF_BACKEND = None

# Optional AES-zip support (not in stdlib)
try:
    import pyzipper
    HAVE_PYZIPPER = True
except ImportError:
    HAVE_PYZIPPER = False


# ---------------------------------------------------------------------------
# Core cracking logic (kept separate from the GUI so it's easy to test/reuse)
# ---------------------------------------------------------------------------

def try_zip_password(zip_path, password):
    """Return True if `password` opens the zip at `zip_path`."""
    pwd_bytes = password.encode("utf-8", errors="ignore")
    try:
        # Prefer pyzipper if available -- it transparently handles both
        # classic ZipCrypto and WinZip/7-Zip AES encrypted archives.
        if HAVE_PYZIPPER:
            with pyzipper.AESZipFile(zip_path) as zf:
                zf.setpassword(pwd_bytes)
                bad = zf.testzip()
                return bad is None
        else:
            with zipfile.ZipFile(zip_path) as zf:
                zf.setpassword(pwd_bytes)
                bad = zf.testzip()  # reads every member; raises on bad password
                return bad is None
    except RuntimeError:
        return False  # wrong password
    except (zipfile.BadZipFile, Exception):
        return False


def try_pdf_password(pdf_path, password):
    """Return True if `password` decrypts the PDF at `pdf_path`."""
    if pypdf is None:
        raise RuntimeError(
            "No PDF library found. Install one with: pip install pypdf"
        )
    try:
        reader = pypdf.PdfReader(pdf_path)
        if not reader.is_encrypted:
            return True  # not even encrypted
        result = reader.decrypt(password)
        # pypdf returns 0 = failed, 1 = user password ok, 2 = owner password ok
        if isinstance(result, int):
            return result != 0
        return bool(result)
    except Exception:
        return False


def iter_wordlist(path):
    """Yield candidate passwords from a wordlist file, one per line."""
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            word = line.rstrip("\r\n")
            if word:
                yield word


def iter_bruteforce(charset, min_len, max_len):
    """Yield every combination of `charset` from min_len to max_len."""
    for length in range(min_len, max_len + 1):
        for combo in itertools.product(charset, repeat=length):
            yield "".join(combo)


def count_bruteforce(charset, min_len, max_len):
    total = 0
    n = len(charset)
    for length in range(min_len, max_len + 1):
        total += n ** length
    return total


# ---------------------------------------------------------------------------
# GUI
# ---------------------------------------------------------------------------

class PasswordRecoveryApp:
    def __init__(self, root):
        self.root = root
        root.title("ZIP / PDF Password Recovery Tool")
        root.geometry("640x560")
        root.minsize(600, 520)

        self.worker_thread = None
        self.stop_event = threading.Event()
        self.ui_queue = queue.Queue()

        self._build_widgets()
        self._poll_queue()

    # ---------------- UI construction ----------------
    def _build_widgets(self):
        pad = {"padx": 10, "pady": 6}

        # File selection
        file_frame = ttk.LabelFrame(self.root, text="Target File")
        file_frame.pack(fill="x", **pad)

        self.file_path_var = tk.StringVar()
        ttk.Entry(file_frame, textvariable=self.file_path_var).pack(
            side="left", fill="x", expand=True, padx=(10, 5), pady=8
        )
        ttk.Button(file_frame, text="Browse...", command=self.browse_file).pack(
            side="left", padx=(0, 10), pady=8
        )

        self.file_type_var = tk.StringVar(value="auto")
        type_frame = ttk.Frame(self.root)
        type_frame.pack(fill="x", **pad)
        ttk.Label(type_frame, text="File type:").pack(side="left")
        for label, val in [("Auto-detect", "auto"), ("ZIP", "zip"), ("PDF", "pdf")]:
            ttk.Radiobutton(
                type_frame, text=label, value=val, variable=self.file_type_var
            ).pack(side="left", padx=8)

        # Attack mode
        mode_frame = ttk.LabelFrame(self.root, text="Attack Mode")
        mode_frame.pack(fill="x", **pad)
        self.mode_var = tk.StringVar(value="dictionary")
        ttk.Radiobutton(
            mode_frame, text="Dictionary (wordlist)", value="dictionary",
            variable=self.mode_var, command=self._refresh_mode
        ).grid(row=0, column=0, sticky="w", padx=10, pady=4)
        ttk.Radiobutton(
            mode_frame, text="Brute-force", value="bruteforce",
            variable=self.mode_var, command=self._refresh_mode
        ).grid(row=0, column=1, sticky="w", padx=10, pady=4)

        # Dictionary sub-frame
        self.dict_frame = ttk.Frame(mode_frame)
        self.dict_frame.grid(row=1, column=0, columnspan=2, sticky="ew", padx=10, pady=4)
        self.wordlist_var = tk.StringVar()
        ttk.Entry(self.dict_frame, textvariable=self.wordlist_var, width=50).pack(
            side="left", fill="x", expand=True
        )
        ttk.Button(self.dict_frame, text="Browse...", command=self.browse_wordlist).pack(
            side="left", padx=5
        )

        # Brute-force sub-frame
        self.brute_frame = ttk.Frame(mode_frame)
        self.brute_frame.grid(row=2, column=0, columnspan=2, sticky="ew", padx=10, pady=4)

        self.use_lower = tk.BooleanVar(value=True)
        self.use_upper = tk.BooleanVar(value=False)
        self.use_digits = tk.BooleanVar(value=True)
        self.use_symbols = tk.BooleanVar(value=False)
        charset_row = ttk.Frame(self.brute_frame)
        charset_row.pack(fill="x", pady=2)
        ttk.Checkbutton(charset_row, text="a-z", variable=self.use_lower).pack(side="left", padx=4)
        ttk.Checkbutton(charset_row, text="A-Z", variable=self.use_upper).pack(side="left", padx=4)
        ttk.Checkbutton(charset_row, text="0-9", variable=self.use_digits).pack(side="left", padx=4)
        ttk.Checkbutton(charset_row, text="symbols", variable=self.use_symbols).pack(side="left", padx=4)

        len_row = ttk.Frame(self.brute_frame)
        len_row.pack(fill="x", pady=2)
        ttk.Label(len_row, text="Min length:").pack(side="left", padx=4)
        self.min_len_var = tk.IntVar(value=1)
        ttk.Spinbox(len_row, from_=1, to=12, width=4, textvariable=self.min_len_var).pack(side="left")
        ttk.Label(len_row, text="Max length:").pack(side="left", padx=8)
        self.max_len_var = tk.IntVar(value=4)
        ttk.Spinbox(len_row, from_=1, to=12, width=4, textvariable=self.max_len_var).pack(side="left")
        ttk.Label(
            len_row, text="(brute-force grows fast -- keep max length small)",
            foreground="#888"
        ).pack(side="left", padx=8)

        self._refresh_mode()

        # Controls
        ctrl_frame = ttk.Frame(self.root)
        ctrl_frame.pack(fill="x", **pad)
        self.start_btn = ttk.Button(ctrl_frame, text="Start", command=self.start_attack)
        self.start_btn.pack(side="left", padx=(0, 8))
        self.stop_btn = ttk.Button(ctrl_frame, text="Stop", command=self.stop_attack, state="disabled")
        self.stop_btn.pack(side="left")

        # Progress
        prog_frame = ttk.LabelFrame(self.root, text="Progress")
        prog_frame.pack(fill="x", **pad)
        self.progress = ttk.Progressbar(prog_frame, mode="determinate")
        self.progress.pack(fill="x", padx=10, pady=(10, 4))
        self.status_var = tk.StringVar(value="Idle.")
        ttk.Label(prog_frame, textvariable=self.status_var).pack(anchor="w", padx=10, pady=(0, 10))

        # Log
        log_frame = ttk.LabelFrame(self.root, text="Log")
        log_frame.pack(fill="both", expand=True, **pad)
        self.log_text = tk.Text(log_frame, height=10, state="disabled", wrap="word")
        self.log_text.pack(fill="both", expand=True, padx=10, pady=10)

        if pypdf is None:
            self._log(
                "Note: no PDF library detected. Install one with 'pip install pypdf' "
                "to enable PDF recovery."
            )
        if not HAVE_PYZIPPER:
            self._log(
                "Note: 'pyzipper' not installed -- AES-encrypted ZIPs (WinZip/7-Zip AES mode) "
                "may not be supported. 'pip install pyzipper' adds that support. "
                "Classic ZipCrypto zips work without it."
            )

    def _refresh_mode(self):
        if self.mode_var.get() == "dictionary":
            self.dict_frame.grid()
            self.brute_frame.grid_remove()
        else:
            self.brute_frame.grid()
            self.dict_frame.grid_remove()

    # ---------------- File pickers ----------------
    def browse_file(self):
        path = filedialog.askopenfilename(
            title="Select ZIP or PDF file",
            filetypes=[("ZIP/PDF files", "*.zip *.pdf"), ("All files", "*.*")],
        )
        if path:
            self.file_path_var.set(path)

    def browse_wordlist(self):
        path = filedialog.askopenfilename(
            title="Select wordlist file",
            filetypes=[("Text files", "*.txt"), ("All files", "*.*")],
        )
        if path:
            self.wordlist_var.set(path)

    # ---------------- Logging / queue helpers ----------------
    def _log(self, msg):
        self.ui_queue.put(("log", msg))

    def _poll_queue(self):
        try:
            while True:
                kind, payload = self.ui_queue.get_nowait()
                if kind == "log":
                    self.log_text.configure(state="normal")
                    self.log_text.insert("end", payload + "\n")
                    self.log_text.see("end")
                    self.log_text.configure(state="disabled")
                elif kind == "status":
                    self.status_var.set(payload)
                elif kind == "progress":
                    current, total = payload
                    if total > 0:
                        self.progress.configure(mode="determinate", maximum=total, value=current)
                    else:
                        self.progress.configure(mode="indeterminate")
                elif kind == "done":
                    self._on_attack_finished(payload)
        except queue.Empty:
            pass
        self.root.after(100, self._poll_queue)

    # ---------------- Attack control ----------------
    def start_attack(self):
        file_path = self.file_path_var.get().strip()
        if not file_path or not os.path.isfile(file_path):
            messagebox.showerror("Error", "Please select a valid target file.")
            return

        file_type = self.file_type_var.get()
        if file_type == "auto":
            ext = os.path.splitext(file_path)[1].lower()
            if ext == ".zip":
                file_type = "zip"
            elif ext == ".pdf":
                file_type = "pdf"
            else:
                messagebox.showerror("Error", "Could not auto-detect file type; choose ZIP or PDF.")
                return

        if file_type == "pdf" and pypdf is None:
            messagebox.showerror(
                "Missing dependency", "No PDF library found. Run: pip install pypdf"
            )
            return

        mode = self.mode_var.get()
        if mode == "dictionary":
            wordlist = self.wordlist_var.get().strip()
            if not wordlist or not os.path.isfile(wordlist):
                messagebox.showerror("Error", "Please select a valid wordlist file.")
                return
            candidate_source = ("dictionary", wordlist)
        else:
            charset = ""
            if self.use_lower.get():
                charset += string.ascii_lowercase
            if self.use_upper.get():
                charset += string.ascii_uppercase
            if self.use_digits.get():
                charset += string.digits
            if self.use_symbols.get():
                charset += "!@#$%^&*()-_=+"
            if not charset:
                messagebox.showerror("Error", "Select at least one character set.")
                return
            min_len, max_len = self.min_len_var.get(), self.max_len_var.get()
            if min_len < 1 or max_len < min_len:
                messagebox.showerror("Error", "Invalid min/max length.")
                return
            total_guesses = count_bruteforce(charset, min_len, max_len)
            if total_guesses > 50_000_000:
                if not messagebox.askyesno(
                    "Large search space",
                    f"This search space has about {total_guesses:,} combinations "
                    "and could take a very long time. Continue anyway?",
                ):
                    return
            candidate_source = ("bruteforce", charset, min_len, max_len)

        self.stop_event.clear()
        self.start_btn.configure(state="disabled")
        self.stop_btn.configure(state="normal")
        self.progress.configure(value=0)
        self._log(f"Starting {mode} attack on {os.path.basename(file_path)} ({file_type.upper()})...")

        self.worker_thread = threading.Thread(
            target=self._run_attack,
            args=(file_path, file_type, candidate_source),
            daemon=True,
        )
        self.worker_thread.start()

    def stop_attack(self):
        self.stop_event.set()
        self._log("Stop requested -- finishing current check...")

    def _on_attack_finished(self, result):
        self.start_btn.configure(state="normal")
        self.stop_btn.configure(state="disabled")
        found, elapsed, tried = result
        if found is not None:
            self.status_var.set(f"Password found: {found}")
            self._log(f"SUCCESS: password is '{found}' (tried {tried} candidates in {elapsed:.1f}s)")
            messagebox.showinfo("Password found", f"The password is:\n\n{found}")
        elif self.stop_event.is_set():
            self.status_var.set("Stopped by user.")
            self._log(f"Stopped after trying {tried} candidates in {elapsed:.1f}s.")
        else:
            self.status_var.set("Password not found.")
            self._log(f"Finished: password not found after trying {tried} candidates in {elapsed:.1f}s.")
            messagebox.showwarning("Not found", "No matching password was found.")

    # ---------------- Worker (runs in background thread) ----------------
    def _run_attack(self, file_path, file_type, candidate_source):
        checker = try_zip_password if file_type == "zip" else try_pdf_password
        start_time = time.time()
        tried = 0
        found = None

        if candidate_source[0] == "dictionary":
            wordlist_path = candidate_source[1]
            total = sum(1 for _ in iter_wordlist(wordlist_path))
            candidates = iter_wordlist(wordlist_path)
        else:
            _, charset, min_len, max_len = candidate_source
            total = count_bruteforce(charset, min_len, max_len)
            candidates = iter_bruteforce(charset, min_len, max_len)

        self.ui_queue.put(("progress", (0, total)))
        last_ui_update = 0

        for candidate in candidates:
            if self.stop_event.is_set():
                break
            tried += 1
            try:
                if checker(file_path, candidate):
                    found = candidate
                    break
            except RuntimeError as e:
                self._log(f"Error: {e}")
                break

            now = time.time()
            if now - last_ui_update > 0.1:
                self.ui_queue.put(("progress", (tried, total)))
                self.ui_queue.put(("status", f"Trying... {tried:,}/{total:,} ({candidate})"))
                last_ui_update = now

        elapsed = time.time() - start_time
        self.ui_queue.put(("progress", (tried, max(total, tried))))
        self.ui_queue.put(("done", (found, elapsed, tried)))


def main():
    root = tk.Tk()
    try:
        style = ttk.Style()
        if "clam" in style.theme_names():
            style.theme_use("clam")
    except Exception:
        pass
    app = PasswordRecoveryApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()

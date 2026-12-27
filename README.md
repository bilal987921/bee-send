# 🐝 Bee Send v2.0 — Secure 100GB+ P2P & Internet File Transfer

Fast, end-to-end encrypted file & folder transfer for Windows — **zero cloud storage**, **auto-resume**, and **no IP / port forwarding** needed when paired with `bee_relay.py`.

🌐 **Download Website:** [https://bilal987921.github.io/bee-send](https://bilal987921.github.io/bee-send)  
📥 **Latest Windows `.exe`:** [Download Latest Release](https://github.com/bilal987921/bee-send/releases/latest)

---

## ✨ What's New in v2.0.0
- **🌐 Internet Code Mode (No IP / No Port Forwarding):** Send files from anywhere behind NAT/CGNAT/Starlink using only a short secret code (`BEE-XXXX-XX`) through the included zero-knowledge relay (`bee_relay.py`).
- **📁 Folders & Multi-File Queue:** Drag & drop multiple files and entire folders at once while keeping exact subfolder structure.
- **⏸ Pause / Resume & ⏹ Cancel:** True thread-safe Pause/Resume and instant Cancel with automatic `.beesend.part` recovery.
- **⚡ Real-Time Speed & ETA:** Throttled UI updates showing MB/s, ETA (`MM:SS`), and active file count (`File 2/15`).
- **🛡 Hardened Security Audit Fixes:**
  - Constant-time challenge & token checks (`hmac.compare_digest`)
  - Per-stream authenticated `session_token` (prevents unauthorized LAN stream hijacking)
  - Bounded frame sizes (`ct_len` cap prevents OOM crashes)
  - Strict `safe_rel_path()` path-traversal protection + symlink skipping
  - Atomic `.tmp` + `os.replace` Auto-Resume state saves

## 🚀 Host Your Own Zero-Knowledge Relay (Optional, Free)
`bee_relay.py` uses **zero external packages** (Python stdlib only), stores **zero bytes on disk**, and cannot decrypt your files:

```bash
python3 bee_relay.py --host 0.0.0.0 --port 49155
```

Then enter `YOUR_SERVER_IP:49155` inside **Bee Send → Settings**.

## 🛠 Build From Source (Windows)
1. Install Python 3.11+ (check *Add Python to PATH*).
2. Double-click `build_exe.bat`.
3. Open `dist\Bee Send.exe`.

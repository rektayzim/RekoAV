<p align="center">
  <img src="rekoav_figma_transparent.png" width="88" alt="RekoAV Logo" />
</p>

<h1 align="center">RekoAV Lite</h1>

<p align="center">Lightweight Windows antivirus written in Rust.</p>

<p align="center">
  <a href="https://github.com/rektayzim/RekoAV/releases/latest"><img src="https://img.shields.io/github/v/release/rektayzim/RekoAV?style=flat-square&color=00B894&label=release" alt="Release" /></a>
  <a href="https://github.com/rektayzim/RekoAV/releases"><img src="https://img.shields.io/github/downloads/rektayzim/RekoAV/total?style=flat-square&color=1E293B" alt="Downloads" /></a>
  <a href="https://github.com/rektayzim/RekoAV/releases/latest"><img src="https://img.shields.io/badge/platform-Windows%20x64-1E293B?style=flat-square" alt="Platform" /></a>
  <a href="https://www.rust-lang.org/"><img src="https://img.shields.io/badge/built%20with-Rust-1E293B?style=flat-square&logo=rust&logoColor=white" alt="Rust" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/rektayzim/RekoAV?style=flat-square&color=1E293B" alt="License" /></a>
</p>

<p align="center">
  <a href="https://github.com/rektayzim/RekoAV/releases/latest"><img src="https://img.shields.io/badge/Download_Installer_(.exe)-00B894?style=for-the-badge&logo=windows&logoColor=white" alt="Download Installer" /></a>
  &nbsp;
  <a href="https://github.com/rektayzim/RekoAV/releases/latest"><img src="https://img.shields.io/badge/Portable_(.zip)-1E293B?style=for-the-badge&logo=files&logoColor=white" alt="Download Portable" /></a>
  &nbsp;
  <a href="https://github.com/rektayzim/RekoAV/issues"><img src="https://img.shields.io/badge/Report_a_Bug-334155?style=for-the-badge&logo=github&logoColor=white" alt="Report a Bug" /></a>
</p>

<p align="center">
  <a href="https://www.virustotal.com/gui/file/49509ab41a40fcf011b8f1301d55f7dab34390f6a1c43970039f7faf4f56eaaf"><img src="https://img.shields.io/badge/VirusTotal_Scan_Report-394EFF?style=for-the-badge&logo=virustotal&logoColor=white" alt="VirusTotal" /></a>
</p>

> [!CAUTION]
> $\color{#ef4444}{\underline{\textbf{VirusTotal (1/63 False Positive)}}}$
>
> One minor engine (`Huorong`) currently flags the installer because it is unsigned and bundles the ~107 MB ClamAV signature database inside the setup overlay. All major engines (Microsoft, Kaspersky, Bitdefender, ESET, Malwarebytes, etc.) report it clean. You can also inspect the source code and build it yourself.

---

RekoAV Lite is a lightweight Windows antivirus written in Rust. This is my first project, and I built it with help from Google Antigravity as a fast, low-overhead scanner and real-time guard that doesn't feel bloated or get in the way.

## What it does

- Scans files using the official ClamAV 1.5.5 engine (`clamd` + `freshclam`) with Cisco Talos signatures (3.6M+ definitions), talking over local loopback (`127.0.0.1`) with `zINSTREAM` fallback for Unicode paths.
- Runs built-in YARA-style pattern rules and SHA-256 hash checks for common Windows threats like PowerShell download cradles, shadow-copy wipers, credential stealers, clippers, miners, and LOLBins.
- Checks PE32/PE64 binaries statically for packed/RWX sections, high-entropy code, suspicious injection API imports, RTLO/double-extension tricks, and verifies Authenticode + Windows `.cat` catalog signatures via `WinVerifyTrust`.
- Watches Downloads, Desktop, Documents, Temp, AppData, and Startup in real time (`ReadDirectoryChangesW`), monitors newly started processes and Base64-encoded PowerShell commands, and flags rapid mass-encryption patterns.
- Encrypts quarantined files with AES-256-GCM using a per-user key protected by Windows DPAPI.
- Supports Dark, Light, and System themes, plus instant switching between English, Turkish, and Russian.

## Download

Grab the latest build from the [Releases](https://github.com/rektayzim/RekoAV/releases/latest) page:

| Package | Description |
| --- | --- |
| `RekoAV-Lite-Setup-2.0.0-win64.exe` | Windows installer (`%LOCALAPPDATA%\Programs\RekoAV`, no admin required). Includes ClamAV engine + current signatures. |
| `RekoAV-Lite-Portable-2.0.0-win64.zip` | Portable archive. Unzip anywhere and run `app\RekoAV.exe`. |
| `SHA256SUMS.txt` | SHA-256 checksums for verifying downloads. |

## Good to know

- **Windows SmartScreen:** Since this is an independent open-source project without a paid EV code-signing certificate, SmartScreen may warn you on first launch. Check `SHA256SUMS.txt` if you want to be sure, then click **More info → Run anyway**.
- **Windows Defender:** Microsoft only lets commercial MVI partners register in Windows Security Center and auto-disable Defender. RekoAV Lite runs fine alongside Defender, or you can turn off Defender's real-time protection manually in Windows Security if you prefer.

## Building from source (developers only)

Regular users don't need Rust — just grab the installer or portable ZIP above. If you want to compile it yourself, you need Rust (`x86_64-pc-windows-gnu` or MSVC) and MinGW `windres` (for the app icon resource).

```powershell
cd rust
cargo build --release --bin RekoAV
cargo test --test detection_e2e -- --nocapture
```

To build the Windows installer yourself (requires Inno Setup 6):

```powershell
ISCC.exe installer\RekoAV.iss
```

## License

The RekoAV Lite source code is released under the license in [LICENSE](LICENSE). Release binaries include the Cisco Talos ClamAV engine (`clamd`, `freshclam`, `libclamav`), which is licensed under GPL-2.0 (see `engine/clamav/COPYING.txt`).

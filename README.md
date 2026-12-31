# AI CyberShield

Windows app that watches a folder for ransomware-like activity, explains alerts and recovers files.

## Build on Windows
1. Install Python 3.12 from python.org (tick "Add python.exe to PATH").
2. Unzip, then double-click `build_windows.bat` (needs internet).
3. Run `dist\CyberShield\CyberShield.exe`. The window uses Microsoft Edge WebView2.
4. Optional installer: compile `installer.iss` with Inno Setup.

The dashboard is already built in `web/`. To change it: `cd frontend`, `npm install`, `npx vite build`.

## Demo for viva
Dashboard > Use practice folder > Run safe attack simulation > Investigation >
Quarantine > Recover > Mark resolved > Reports.

## Code map
| File | Job |
| --- | --- |
| cybershield/engine.py | monitoring, detection, incidents, quarantine, recovery |
| cybershield/store.py | SQLite, key protection, encrypted backups |
| cybershield/system.py | processes, network, trust, privacy, sign-ins, links |
| cybershield/api.py | protected local API and report |
| main.py | starts everything and opens the window |
| frontend/src | React screens |

## Security design
- Server listens on 127.0.0.1 only, on a random port.
- Every API call needs a new random token each launch; the Host header is checked.
- Content Security Policy, no CORS, no API documentation pages.
- Backups and quarantine are encrypted; the key is protected by Windows DPAPI. Hashes are checked before restore.
- Paths are confined to the protected folder; symlinks and system folders are refused.
- Stopping processes, quarantine and recovery need the user's confirmation.

## Limits
- Detection is rules plus an Isolation Forest whose starting baseline is simulated. It can miss attacks or raise false alarms.
- It cannot tell which process changed a file, and does not block an attack or replace an antivirus.
- Malware running as your Windows user could tamper with the app or its backups. Keep a separate offline backup.
- A slow attack could enter the backups. Folder limit 3000 files; files over 20 MB are skipped.
- Privacy records, signatures and sign-in events depend on Windows and its permissions.
- Not independently security audited.

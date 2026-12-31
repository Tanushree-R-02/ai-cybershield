"""Processes, network, trust score, privacy, sign-in failures and URL checks."""
import ipaddress
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import urlsplit

import psutil

CRITICAL = {"system", "system idle process", "registry", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe",
            "services.exe", "lsass.exe", "svchost.exe", "explorer.exe", "dwm.exe", "msmpeng.exe"}
NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0
_signatures = {}


def _risky_location(exe):
    low = exe.lower().replace("\\", "/")
    temp = tempfile.gettempdir().lower().replace("\\", "/")
    return low.startswith(temp) or "/downloads/" in low or "/appdata/local/temp/" in low


def processes():
    out = []
    for p in psutil.process_iter(["pid", "name", "exe", "create_time", "memory_info"]):
        i = p.info
        exe = i["exe"] or ""
        mem = i["memory_info"].rss // 1_000_000 if i["memory_info"] else 0
        out.append({"pid": i["pid"], "name": i["name"] or "?", "exe": exe, "created": i["create_time"],
                    "memory": mem, "flag": bool(exe) and _risky_location(exe)})
    return sorted(out, key=lambda x: (not x["flag"], -x["memory"]))[:150]


def connections():
    out = []
    try:
        for c in psutil.net_connections(kind="inet"):
            if c.status != "ESTABLISHED" or not c.raddr:
                continue
            try:
                name = psutil.Process(c.pid).name() if c.pid else "?"
            except psutil.Error:
                name = "?"
            ip = ipaddress.ip_address(c.raddr.ip)
            out.append({"process": name, "pid": c.pid, "ip": c.raddr.ip, "port": c.raddr.port,
                        "public": ip.is_global})
    except psutil.Error:
        pass
    return out


def context_lines():
    """Activity seen around an incident. Timing is not proof of cause."""
    now, lines = time.time(), []
    for p in processes():
        if p["created"] and now - p["created"] < 120:
            lines.append(f"Recently started process: {p['name']} (PID {p['pid']})")
    lines += [f"Open internet connection: {c['process']} to {c['ip']}:{c['port']}"
              for c in connections() if c["public"]]
    return lines[:15]


def stop_process(pid, created):
    p = psutil.Process(pid)
    if abs(p.create_time() - created) > 1:
        raise ValueError("That process has already changed. Refresh the list.")
    mine = psutil.Process()
    if pid <= 4 or pid == mine.pid or pid in {x.pid for x in mine.parents()} or p.name().lower() in CRITICAL:
        raise ValueError("CyberShield will not stop a system process or itself.")
    name = p.name()
    p.terminate()
    return name


def signature(exe):
    if sys.platform != "win32" or not exe:
        return "Unavailable"
    if exe not in _signatures:
        try:
            # The path travels in an environment variable so it is never parsed as a command.
            r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command",
                                "(Get-AuthenticodeSignature -LiteralPath $env:CS_PATH).Status"],
                               env={**os.environ, "CS_PATH": exe}, capture_output=True, text=True,
                               timeout=15, creationflags=NO_WINDOW)
            _signatures[exe] = r.stdout.strip() or "Unknown"
        except (OSError, subprocess.SubprocessError):
            return "Unknown"
    return _signatures[exe]


def trust(exe):
    if not exe or not Path(exe).is_file():
        raise ValueError("Program file not available.")
    score, reasons = 60, []
    status = signature(exe)
    if status == "Valid":
        score += 30
        reasons.append("Has a valid digital signature.")
    elif status == "Unavailable":
        reasons.append("Signature checks work on Windows only.")
    else:
        score -= 25
        reasons.append(f"Digital signature status: {status}.")
    if _risky_location(exe):
        score -= 25
        reasons.append("Runs from a temporary or Downloads folder.")
    else:
        score += 5
        reasons.append("Does not run from a temporary or Downloads folder.")
    return {"score": max(0, min(100, score)), "reasons": reasons}


def privacy():
    if sys.platform != "win32":
        return {"available": False, "items": []}
    import winreg
    items = []
    base = r"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore"
    for capability in ("webcam", "microphone", "location"):
        stack = [f"{base}\\{capability}"]
        while stack:
            path = stack.pop()
            try:
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, path) as key:
                    subkeys, _, _ = winreg.QueryInfoKey(key)
                    stack += [f"{path}\\{winreg.EnumKey(key, i)}" for i in range(subkeys)]
                    try:
                        start = winreg.QueryValueEx(key, "LastUsedTimeStart")[0]
                        stop = winreg.QueryValueEx(key, "LastUsedTimeStop")[0]
                    except OSError:
                        continue
                    if start:
                        items.append({"capability": capability, "app": path.rsplit("\\", 1)[-1].replace("#", "\\"),
                                      "last": start / 1e7 - 11644473600, "active": stop == 0})
            except OSError:
                continue
    return {"available": True, "items": sorted(items, key=lambda x: -x["last"])}


def failed_logins():
    if sys.platform != "win32":
        return {"available": False, "count": 0}
    query = "*[System[(EventID=4625) and TimeCreated[timediff(@SystemTime) <= 86400000]]]"
    try:
        r = subprocess.run(["wevtutil", "qe", "Security", f"/q:{query}", "/c:100", "/f:xml"],
                           capture_output=True, text=True, timeout=15, creationflags=NO_WINDOW)
    except (OSError, subprocess.SubprocessError):
        return {"available": False, "count": 0}
    return {"available": r.returncode == 0, "count": r.stdout.count("<Event ")}


def check_url(url):
    """Offline warning signs only. A clean result does not prove a link is safe."""
    text = url.strip()
    parts = urlsplit(text if "://" in text else "http://" + text)
    host = (parts.hostname or "").lower()
    if not host:
        raise ValueError("Enter a web address.")
    signs = []
    if parts.scheme != "https":
        signs.append((25, "Does not use HTTPS."))
    if parts.username:
        signs.append((35, "Has a name before @, which can disguise the real site."))
    try:
        ipaddress.ip_address(host)
        signs.append((35, "Uses a raw IP address instead of a domain name."))
    except ValueError:
        if host.count(".") >= 4:
            signs.append((20, "Has an unusually long chain of subdomains."))
    if any(label.startswith("xn--") for label in host.split(".")) or not host.isascii():
        signs.append((35, "Uses characters that can imitate another domain."))
    if host in {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd"}:
        signs.append((25, "Shortened link hides the destination."))
    words = [w for w in ("login", "verify", "secure", "update", "account", "password") if w in text.lower()]
    if len(words) >= 2:
        signs.append((20, "Uses pressure words: " + ", ".join(words) + "."))
    if host.count("-") >= 3:
        signs.append((15, "Domain has many hyphens."))
    return {"host": host, "risk": min(100, sum(s for s, _ in signs)), "signs": [m for _, m in signs]}

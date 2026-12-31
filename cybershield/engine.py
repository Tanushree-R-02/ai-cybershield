"""File protection: monitoring, detection, incidents, quarantine and recovery."""
import hashlib
import math
import os
import random
import threading
import time
import uuid
from collections import Counter
from pathlib import Path

from sklearn.ensemble import IsolationForest
from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

from .store import Store

DECOY = "!passwords_backup.txt"
DECOY_TEXT = b"Decoy file placed by CyberShield. Nothing should ever change it.\n"
MARKER = ".cybershield_demo"
WINDOW = 10
MAX_SIZE = 20_000_000
MAX_FILES = 3000


def digest(data):
    return hashlib.sha256(data).hexdigest()


def entropy(data):
    data = data[:65536]
    if not data:
        return 0.0
    return -sum(c / len(data) * math.log2(c / len(data)) for c in Counter(data).values())


class Handler(FileSystemEventHandler):
    def __init__(self, shield):
        self.shield = shield

    def on_any_event(self, e):
        if e.is_directory or e.event_type not in ("created", "modified", "deleted", "moved"):
            return
        if e.event_type == "moved":
            self.shield.record("renamed", e.src_path)
            self.shield.record("created", e.dest_path)
        else:
            self.shield.record(e.event_type, e.src_path)


class Shield:
    def __init__(self, data_dir, demo_dir=None):
        self.store = Store(data_dir)
        self.demo_dir = Path(demo_dir or Path.home() / "CyberShieldDemo").resolve()
        self.lock = threading.RLock()
        self.event_lock = threading.Lock()  # separate, so stopping the watcher cannot deadlock
        self.pending = []          # (time, kind, relative path)
        self.recent = []           # shown in the live view
        self.observer = None
        self.folder = None
        self.context = lambda: []  # extra timeline lines (processes, connections)
        self._train()

    # ---------- model ----------
    def _train(self):
        """Simulated normal activity plus quiet activity learned on this computer."""
        rng = random.Random(1)
        base = [[rng.randint(1, 4), rng.choice([0, 0, 0, 1]), 0, rng.choice([0, 0, 1, 2])] for _ in range(500)]
        learned = self.store.get("samples", [])
        self.trained_on = len(learned)
        self.model = IsolationForest(random_state=1, contamination=0.02).fit(base + learned)

    def _learn(self, features):
        samples = (self.store.get("samples", []) + [features])[-2000:]
        self.store.set("samples", samples)
        if len(samples) - self.trained_on >= 50:
            self._train()

    # ---------- folder protection ----------
    def validate(self, folder):
        path = Path(folder).expanduser().resolve()
        home, data = Path.home().resolve(), self.store.root.resolve()
        if not path.is_dir():
            raise ValueError("That folder does not exist.")
        if path == Path(path.anchor) or path == home or path in home.parents:
            raise ValueError("Choose a specific folder, not a whole drive or your home folder.")
        if path == data or data in path.parents or path in data.parents:
            raise ValueError("That folder overlaps CyberShield's own data.")
        for var in ("SystemRoot", "ProgramFiles", "ProgramFiles(x86)"):
            system = os.environ.get(var)
            if system and (path == Path(system) or Path(system) in path.parents):
                raise ValueError("Windows and program folders cannot be protected.")
        return path

    def safe(self, rel):
        """Resolve a stored relative path and refuse anything that leaves the folder."""
        target = self.folder / rel
        resolved = target.parent.resolve() / target.name
        if self.folder not in resolved.parents or target.is_symlink():
            raise ValueError("Unsafe path")
        return target

    def read(self, rel):
        path = self.safe(rel)
        if not path.is_file() or path.stat().st_size > MAX_SIZE:
            return None
        return path.read_bytes()

    @property
    def key(self):
        return digest(str(self.folder).encode())[:16]

    @property
    def manifest(self):
        return self.store.get(f"manifest:{self.key}", {})

    @property
    def incident(self):
        return self.store.get(f"incident:{self.key}") if self.folder else None

    def _save_incident(self, value):
        self.store.set(f"incident:{self.key}", value)

    def _backup(self, rel, manifest):
        data = self.read(rel)
        if data is not None:
            manifest[rel] = {"hash": self.store.put_blob(data), "entropy": entropy(data), "size": len(data)}

    def protect(self, folder):
        path = self.validate(folder)
        files = []
        for p in path.rglob("*"):
            if p.is_file() and not p.is_symlink():
                files.append(p)
                if len(files) > MAX_FILES:
                    raise ValueError(f"Choose a folder with at most {MAX_FILES} files.")
        with self.lock:
            self.stop()
            self.folder = path
            self.pending, self.recent = [], []
            # An open incident means files may be damaged: keep the older backups.
            if not self.incident:
                decoy = path / DECOY
                if not decoy.exists():
                    decoy.write_bytes(DECOY_TEXT)
                    files.append(decoy)
                manifest = {}
                for p in files:
                    try:
                        self._backup(p.relative_to(path).as_posix(), manifest)
                    except (OSError, ValueError):
                        continue
                self.store.set(f"manifest:{self.key}", manifest)
            self.observer = Observer()
            self.observer.schedule(Handler(self), str(path), recursive=True)
            self.observer.start()
            self.store.set("folder", str(path))
            self.store.log("Protection started", str(path))

    def stop(self):
        if self.observer:
            self.observer.stop()
            self.observer.join()
            self.observer = None

    def record(self, kind, full_path):
        try:
            rel = Path(full_path).relative_to(self.folder).as_posix()
        except ValueError:
            return
        item = (time.time(), kind, rel)
        with self.event_lock:
            self.pending.append(item)
            self.recent = (self.recent + [item])[-200:]

    # ---------- detection ----------
    def evaluate(self):
        with self.lock:
            if not self.folder:
                return None
            now = time.time()
            with self.event_lock:
                self.pending = [e for e in self.pending if now - e[0] <= WINDOW]
                events = list(self.pending)
            incident = self.incident
            if not events:
                return incident
            manifest = self.manifest
            changed, removed, new, jumps = set(), set(), set(), set()
            for _, kind, rel in events:
                try:
                    data = self.read(rel)
                    if kind in ("deleted", "renamed") and rel in manifest and not (self.folder / rel).exists():
                        removed.add(rel)
                    if data is None:
                        continue
                    if rel not in manifest:
                        new.add(rel)
                        if entropy(data) > 7.2:
                            jumps.add(rel)
                    elif digest(data) != manifest[rel]["hash"]:
                        changed.add(rel)
                        e = entropy(data)
                        if e > 7.2 and e - manifest[rel]["entropy"] > 1.5:
                            jumps.add(rel)
                except (OSError, ValueError):
                    continue
            hit = changed | removed
            features = [len(hit), len(removed), len(jumps), len(new)]
            score, reasons = 0, {}
            if DECOY in hit:
                score += 60
                reasons["decoy"] = "The decoy file was changed or removed. Normal programs have no reason to touch it."
            if len(hit) >= 5:
                score += 25
                reasons["bulk"] = f"{len(hit)} protected files changed or vanished within {WINDOW} seconds."
            if len(removed) >= 3:
                score += 15
                reasons["removed"] = f"{len(removed)} files were deleted or renamed."
            if len(jumps) >= 3:
                score += 30
                reasons["random"] = f"{len(jumps)} files now look like random data, which is typical of encryption."
            if any(features) and self.model.predict([features])[0] == -1:
                score += 10
                reasons["model"] = "The anomaly model rates this activity as unusual compared with its baseline."
            score = min(score, 100)

            if score < 40 and not incident:
                fresh = {r for t, _, r in events if now - t <= 5}
                settled = {r for t, _, r in events if now - t > 5} - fresh
                if settled:
                    for rel in settled & (changed | new):
                        try:
                            self._backup(rel, manifest)
                        except (OSError, ValueError):
                            continue
                    self.store.set(f"manifest:{self.key}", manifest)
                    with self.event_lock:
                        self.pending = [e for e in self.pending if e[2] not in settled]
                    self._learn(features)
                return None

            if not incident:
                incident = {"id": uuid.uuid4().hex[:8], "started": now, "score": 0, "reasons": {},
                            "affected": [], "new": [], "timeline": []}
                for line in self.context():
                    incident["timeline"].append({"ts": now, "kind": "context", "text": line})
                self.store.log("Incident opened", incident["id"])
            incident["score"] = max(incident["score"], score)
            incident["reasons"].update(reasons)
            incident["affected"] = sorted(set(incident["affected"]) | hit)
            incident["new"] = sorted(set(incident["new"]) | new)
            seen = {(t["ts"], t["kind"], t["text"]) for t in incident["timeline"]}
            for t, kind, rel in events:
                if (t, kind, rel) not in seen and len(incident["timeline"]) < 500:
                    incident["timeline"].append({"ts": t, "kind": kind, "text": rel})
            self._save_incident(incident)
            return incident

    # ---------- response and recovery ----------
    def _quarantine_data(self, rel, data, why):
        items = self.store.get("quarantine", [])
        items.append({"id": uuid.uuid4().hex, "folder": str(self.folder), "path": rel,
                      "hash": self.store.put_blob(data), "why": why, "ts": time.time()})
        self.store.set("quarantine", items)

    def quarantine(self):
        moved = 0
        with self.lock:
            incident = self.incident
            for rel in incident["new"] if incident else []:
                try:
                    data = self.read(rel)
                    if data is None:
                        continue
                    self._quarantine_data(rel, data, "New file during incident")
                    self.safe(rel).unlink()
                    moved += 1
                except (OSError, ValueError):
                    continue
            if moved:
                self.store.log("Quarantined", f"{moved} file(s)")
        return moved

    def release(self, item_id):
        with self.lock:
            items = self.store.get("quarantine", [])
            item = next((i for i in items if i["id"] == item_id), None)
            if not item or not self.folder or item["folder"] != str(self.folder):
                raise ValueError("Protect the original folder first.")
            target = self.safe(item["path"])
            if target.exists():
                raise ValueError("A file with that name already exists.")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(self.store.get_blob(item["hash"]))
            self.store.set("quarantine", [i for i in items if i["id"] != item_id])
            self.store.log("Released from quarantine", item["path"])

    def recover(self, paths=None):
        restored, failed = [], []
        with self.lock:
            incident, manifest = self.incident, self.manifest
            if not incident:
                return restored, failed
            for rel in incident["affected"]:
                if paths is not None and rel not in paths:
                    continue
                try:
                    data = self.store.get_blob(manifest[rel]["hash"])
                    target = self.safe(rel)
                    current = self.read(rel)
                    if current is not None and current != data:
                        self._quarantine_data(rel, current, "Version replaced by recovery")
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(data)
                    (restored if digest(target.read_bytes()) == manifest[rel]["hash"] else failed).append(rel)
                except Exception:
                    failed.append(rel)
            incident["timeline"].append({"ts": time.time(), "kind": "recovery",
                                         "text": f"{len(restored)} restored, {len(failed)} failed"})
            self._save_incident(incident)
            self.store.log("Recovery", f"{len(restored)} restored, {len(failed)} failed")
        return restored, failed

    def resolve(self):
        with self.lock:
            incident = self.incident
            if not incident:
                return
            history = self.store.get("history", [])
            history.append({**incident, "folder": str(self.folder), "resolved": time.time()})
            self.store.set("history", history[-100:])
            self.store.set(f"incident:{self.key}", None)
            self.pending = []
            self.store.log("Incident resolved", incident["id"])
            self.protect(self.folder)  # take a fresh baseline

    # ---------- safe practice ----------
    def make_demo(self):
        with self.lock:
            d = self.demo_dir
            d.mkdir(parents=True, exist_ok=True)
            if not (d / MARKER).exists() and any(d.iterdir()):
                raise ValueError(f"{d} already has other files in it.")
            (d / MARKER).write_text("Practice folder. Safe to delete.\n")
            self.folder = d
            if not self.incident:
                for i in range(1, 9):
                    (d / f"notes_{i}.txt").write_text(f"Practice note {i}\n" * 200)
            self.protect(d)

    def simulate(self):
        """Harmless imitation of ransomware, limited to the practice folder."""
        if self.folder != self.demo_dir or not (self.demo_dir / MARKER).is_file():
            raise ValueError("Open the practice folder first.")
        for p in sorted(self.demo_dir.glob("notes_*.txt")) + [self.demo_dir / DECOY]:
            if p.is_file() and not p.is_symlink():
                p.write_bytes(os.urandom(4096))
                p.replace(p.with_name(p.name + ".locked"))
        self.store.log("Simulation run", "practice folder")

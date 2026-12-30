"""Validate published feed files and record their generation metadata."""
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

def main(directory):
    root = Path(directory)
    feeds = {}
    for name, minimum in (("ips.txt", 1000), ("domains.txt", 5000), ("urls.txt", 5000)):
        data = (root / name).read_bytes()
        lines = data.decode("utf-8").splitlines()
        if len(lines) < minimum or any(not line.strip() for line in lines) or len(set(lines)) != len(lines):
            raise ValueError(f"Invalid feed: {name}")
        feeds[name] = {"count": len(lines), "sha256": hashlib.sha256(data).hexdigest()}
    source = Path("docs/urlhaus.txt")
    if source.exists():
        data = source.read_bytes()
        lines = data.decode("utf-8").splitlines()
        merged = set((root / "urls.txt").read_text(encoding="utf-8").splitlines())
        if not lines or not set(lines) <= merged or len(set(lines)) != len(lines):
            raise ValueError("Invalid URLhaus subset")
        (root / "urlhaus.txt").write_bytes(data)
        feeds["urlhaus.txt"] = {"count": len(lines), "sha256": hashlib.sha256(data).hexdigest()}
    manifest = {"generated_at": datetime.now(timezone.utc).isoformat(), "feeds": feeds}
    (root / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

if __name__ == "__main__":
    main(sys.argv[1])

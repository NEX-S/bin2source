from __future__ import annotations
from pathlib import Path
import hashlib

def get_cache_dir(binary_path: Path) -> Path:
    binary_bytes = binary_path.read_bytes()
    md5_hash = hashlib.md5(binary_bytes).hexdigest()
    
    cache_dir = Path.home() / ".cache" / "bin2source" / md5_hash
    cache_dir.mkdir(parents=True, exist_ok=True)
    return cache_dir

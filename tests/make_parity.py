"""Regenerate tests/parity.json from the Python implementation (run after changing logic)."""
import json
import sys
from dataclasses import asdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))
from headercheck import core  # noqa: E402
from samples import SAMPLES  # noqa: E402

out = {name: {"raw": raw, "https": https, "pairs": core.parse_raw(raw),
              "report": asdict(core.analyze(core.parse_raw(raw), https))}
       for name, (raw, https) in SAMPLES.items()}
(ROOT / "tests" / "parity.json").write_text(json.dumps(out, indent=1), encoding="utf-8")
print("wrote tests/parity.json")

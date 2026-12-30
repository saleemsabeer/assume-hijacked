"""Check the MITRE ATLAS IDs and names in src/hijacked/atlas.py against MITRE's own file.

Download the ATLAS data (Apache-2.0), then point this at it. Needs PyYAML.

    git clone --depth 1 --branch v2026.12 https://github.com/mitre-atlas/atlas-data
    python bench/atlas_names.py atlas-data
"""
import json
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from hijacked import atlas  # noqa: E402


def official(folder: Path) -> tuple[str, dict[str, str]]:
    """Every technique and mitigation in the release, with a sub-technique named the way ATLAS shows it."""
    data = yaml.safe_load((folder / f"dist/v6/ATLAS-{atlas.RELEASE}.yaml").read_text("utf-8"))
    entries = {**data["techniques"], **data["mitigations"]}
    names = {}
    for atlas_id, entry in entries.items():
        parent = atlas_id.rsplit(".", 1)[0]
        names[atlas_id] = f"{entries[parent]['name']}: {entry['name']}" if atlas_id.count(".") == 2 else entry["name"]
    return data["collection"]["version"], names


def main(folder: Path) -> None:
    release, names = official(folder)
    assert release == atlas.RELEASE, f"this is ATLAS {release}, and atlas.py was written for {atlas.RELEASE}"
    used = {*atlas.ENTRY, *(i for ids in atlas.GOALS.values() for i in ids), *(i for ids in atlas.PROJECTS.values() for i in ids)}
    assert used == set(atlas.NAMES), f"names and mappings disagree: {sorted(used ^ set(atlas.NAMES))}"
    wrong = {atlas_id: (name, names.get(atlas_id)) for atlas_id, name in atlas.NAMES.items() if names.get(atlas_id) != name}
    assert not wrong, f"not what ATLAS {release} says: {wrong}"
    result = {"release": release, "techniques in the release": sum(".T" in i for i in names),
              "mitigations in the release": sum(".M" in i for i in names), "names": dict(sorted(atlas.NAMES.items()))}
    (ROOT / "results/atlas.json").write_text(json.dumps(result, indent=1) + "\n", "utf-8", newline="\n")
    print(json.dumps(result, indent=1))


if __name__ == "__main__":
    main(Path(sys.argv[1]))

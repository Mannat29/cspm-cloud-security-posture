from pathlib import Path
from typing import Any
import yaml

from cspm.engine.rule import Rule


def load_rule(file_path: str | Path) -> Rule:
    """Load a single Rule from a YAML file."""
    path = Path(file_path)
    with path.open("r", encoding="utf-8") as f:
        data: dict[str, Any] = yaml.safe_load(f)
    return Rule(**data)


def load_rules(directory: str | Path) -> list[Rule]:
    """Recursively load all YAML rules from a directory."""
    path = Path(directory)
    if not path.is_dir():
        return []
    rules: list[Rule] = []
    for ext in ("*.yaml", "*.yml"):
        for file in sorted(path.rglob(ext)):
            rules.append(load_rule(file))
    return rules

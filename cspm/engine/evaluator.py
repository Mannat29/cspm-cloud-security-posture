from typing import Any
from cspm.models import Resource


class DictWrapper(dict):
    """Dictionary supporting attribute and item access with safe fallback."""

    def __getattr__(self, name: str) -> Any:
        try:
            val = self[name]
            if isinstance(val, dict):
                return DictWrapper(val)
            return val
        except KeyError:
            return None


def wrap_dict(data: Any) -> Any:
    """Recursively wrap dictionaries to allow attribute access."""
    if isinstance(data, dict):
        return DictWrapper({k: wrap_dict(v) for k, v in data.items()})
    if isinstance(data, list):
        return [wrap_dict(item) for item in data]
    return data


SAFE_BUILTINS: dict[str, Any] = {
    "True": True,
    "False": False,
    "None": None,
    "bool": bool,
    "int": int,
    "float": float,
    "str": str,
    "len": len,
    "any": any,
    "all": all,
    "list": list,
    "dict": dict,
    "set": set,
    "min": min,
    "max": max,
}


def _resolve_path(data: Any, path: str) -> Any:
    parts = path.split(".")
    curr = data
    for part in parts:
        if isinstance(curr, dict):
            curr = curr.get(part)
        elif hasattr(curr, part):
            curr = getattr(curr, part)
        else:
            return None
    return curr


def evaluate_condition(condition: str | dict[str, Any], resource: Resource) -> bool:
    """Evaluate condition against resource. Returns True if resource violates rule."""
    context: dict[str, Any] = {
        "resource": resource,
        "id": resource.id,
        "provider": resource.provider,
        "type": resource.type,
        "name": resource.name,
        "region": resource.region,
        "config": wrap_dict(resource.config),
        "tags": wrap_dict(resource.tags),
    }

    if isinstance(condition, str):
        return bool(eval(condition, {"__builtins__": SAFE_BUILTINS}, context))

    if isinstance(condition, dict):
        if "field" in condition:
            val = _resolve_path(context, condition["field"])
            op = condition.get("operator", "eq")
            expected = condition.get("value")
            if op == "eq":
                return val == expected
            if op == "neq":
                return val != expected
            if op == "in":
                return val in expected if expected is not None else False
            if op == "not_in":
                return val not in expected if expected is not None else False
            if op == "contains":
                return expected in val if val is not None else False
        if "any" in condition:
            return any(evaluate_condition(c, resource) for c in condition["any"])
        if "all" in condition:
            return all(evaluate_condition(c, resource) for c in condition["all"])

    return False

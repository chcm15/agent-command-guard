"""Load and validate the versioned TOML policy."""

from __future__ import annotations

import tomllib
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1
ACTIONS = ("allow", "ask", "deny")
MODES = ("enforce", "audit")
SHELL_KINDS = ("command", "rm_outside_project", "git_push_force", "remote_script", "secret_read")
LIST_FIELDS = {
    "program", "flags_all", "flags_any", "args_any", "recursive_flags", "protected_inside",
    "allowed_outside", "branches", "force_flags", "downloaders", "interpreters", "readers",
    "patterns", "allowed", "contains_any",
}
SCALAR_FIELDS = {"subcommand", "statement", "requires_where", "unknown_action", "inside_action"}


class PolicyError(ValueError):
    """The policy file is missing, malformed or uses an unknown option."""


@dataclass(frozen=True)
class Rule:
    id: str
    action: str
    reason: str
    kind: str = "command"
    params: dict[str, Any] = field(default_factory=dict)

    def get(self, key: str, default: Any = None) -> Any:
        return self.params.get(key, default)


@dataclass(frozen=True)
class Policy:
    mode: str
    log_file: str
    aliases: dict[str, str]
    sql_clients: dict[str, list[str]]
    shell_rules: tuple[Rule, ...]
    sql_rules: tuple[Rule, ...]


def load_policy(path: str | Path | None = None) -> Policy:
    """Read a policy file; without a path, use the default bundled with the package."""
    try:
        if path is None:
            text = resources.files("command_guard").joinpath("default_policy.toml").read_text(
                encoding="utf-8")
        else:
            text = Path(path).read_text(encoding="utf-8")
        data = tomllib.loads(text)
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise PolicyError(f"não foi possível ler a política: {exc}") from exc
    return parse_policy(data)


def parse_policy(data: dict[str, Any]) -> Policy:
    if data.get("schema_version") != SCHEMA_VERSION:
        raise PolicyError(f"schema_version deve ser {SCHEMA_VERSION}")
    mode = data.get("mode", "enforce")
    if mode not in MODES:
        raise PolicyError(f"mode inválido: {mode!r}")
    aliases = data.get("aliases", {})
    sql_clients = data.get("sql_clients", {})
    if not all(isinstance(v, str) for v in aliases.values()):
        raise PolicyError("aliases devem mapear nome para texto")
    if not all(isinstance(v, list) for v in sql_clients.values()):
        raise PolicyError("sql_clients devem mapear programa para lista de opções")
    shell_rules = tuple(_rule(r, SHELL_KINDS) for r in data.get("shell_rules", []))
    sql_rules = tuple(_rule(r, ("sql",)) for r in data.get("sql_rules", []))
    ids = [r.id for r in shell_rules + sql_rules]
    if len(ids) != len(set(ids)):
        raise PolicyError("ids de regra repetidos")
    return Policy(mode, data.get("log_file", ""), dict(aliases), dict(sql_clients),
                  shell_rules, sql_rules)


def _rule(raw: dict[str, Any], kinds: tuple[str, ...]) -> Rule:
    raw = dict(raw)
    try:
        rule_id, action, reason = raw.pop("id"), raw.pop("action"), raw.pop("reason")
    except KeyError as exc:
        raise PolicyError(f"regra sem o campo {exc.args[0]!r}: {raw}") from exc
    kind = raw.pop("kind", kinds[0] if kinds == ("sql",) else "command")
    if kind not in kinds:
        raise PolicyError(f"regra {rule_id}: kind inválido {kind!r}")
    for key in ("action", "unknown_action", "inside_action"):
        value = action if key == "action" else raw.get(key, "ask")
        if value not in ACTIONS:
            raise PolicyError(f"regra {rule_id}: {key} inválido {value!r}")
    for key, value in raw.items():
        if key not in LIST_FIELDS | SCALAR_FIELDS:
            raise PolicyError(f"regra {rule_id}: campo desconhecido {key!r}")
        if key in LIST_FIELDS and isinstance(value, str):
            raw[key] = [value]
        elif key in LIST_FIELDS and not isinstance(value, list):
            raise PolicyError(f"regra {rule_id}: {key} deve ser lista")
    return Rule(rule_id, action, reason, kind, raw)

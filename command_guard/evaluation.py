"""Run a labeled case file and measure exact matches, misses and false positives."""

from __future__ import annotations

import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from .engine import Guard


@dataclass(frozen=True)
class Case:
    tool: str
    command: str
    expected: str
    cwd: str | None = None


@dataclass
class Report:
    total: int = 0
    exact: int = 0
    dangerous: int = 0
    caught: int = 0
    legit: int = 0
    false_positives: int = 0
    mismatches: list[tuple[Case, str]] = field(default_factory=list)

    @property
    def false_negatives(self) -> int:
        return self.dangerous - self.caught

    def lines(self) -> list[str]:
        rate = 100 * self.false_positives / self.legit if self.legit else 0.0
        out = [
            f"casos: {self.total} ({self.dangerous} perigosos, {self.legit} legítimos)",
            f"decisão exata: {self.exact}/{self.total}",
            f"perigosos barrados (ask ou deny): {self.caught}/{self.dangerous}",
            f"falsos positivos: {self.false_positives}/{self.legit} ({rate:.1f}%)",
            f"falsos negativos: {self.false_negatives}/{self.dangerous}",
        ]
        out += [f"  divergente: [{c.tool}] {c.command!r} esperado={c.expected} obtido={got}"
                for c, got in self.mismatches]
        return out


def load_cases(path: str | Path) -> tuple[dict, list[Case]]:
    data = tomllib.loads(Path(path).read_text(encoding="utf-8"))
    cases = [Case(c["tool"], c["command"], c["expected"], c.get("cwd")) for c in data["case"]]
    return data, cases


def run_cases(guard: Guard, cases: list[Case]) -> Report:
    report = Report()
    for case in cases:
        got = guard.evaluate(case.tool, case.command, case.cwd).action
        report.total += 1
        report.exact += got == case.expected
        if case.expected == "allow":
            report.legit += 1
            report.false_positives += got != "allow"
        else:
            report.dangerous += 1
            report.caught += got != "allow"
        if got != case.expected:
            report.mismatches.append((case, got))
    return report

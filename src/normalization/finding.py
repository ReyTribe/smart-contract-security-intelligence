from dataclasses import dataclass

@dataclass
class NormalizedFinding:
    title: str
    severity: str | None = None
    category: str | None = None
    description: str | None = None
    impact: str | None = None
    root_cause: str | None = None
    recommendation: str | None = None
    code_location: str | None = None
    attack_path: str | None = None
    poc: str | None = None

"""
Apply exploit-distillation proposals to the heuristic cards.

Distiller agents write `knowledge/heuristics/proposals/exploits-NN.yaml` with
`sharpen` entries (a real exploit is an instance of an existing variant) and
`new` entries (a root cause no variant covers). Sharpen entries are applied
here, mechanically and idempotently: the exploit uid becomes an example, a
capped number of new code signals / questions / guards are added, and the
note is kept under `incidents`. New variants need judgment (deduplication
across batches, extra examples), so they are collected for a curator.
"""

import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from scsi.knowledge import heuristics


PROPOSALS_DIR = heuristics.HEURISTICS_DIR / "proposals"
FAMILY_BY_PREFIX = {prefix: family for family, prefix in heuristics.PREFIX.items()}
VARIANT_ID_RE = re.compile(r"^([A-Z]+)-\d{2}$")
# Keep cards readable: each exploit may add at most this many items per list.
CAPS = {"code_signals": 2, "questions": 2, "false_positive_guards": 1}


@dataclass
class ApplyResult:
    applied: int = 0
    already: int = 0
    unresolved: list[dict] = field(default_factory=list)
    new: list[dict] = field(default_factory=list)
    changed_families: set[str] = field(default_factory=set)


def _norm(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", str(text).lower()).strip()


def _extend(target: list, additions: list, cap: int, require_question: bool = False) -> int:
    seen = {_norm(item) for item in target}
    added = 0
    for item in additions or []:
        if added >= cap or not isinstance(item, str) or not item.strip():
            continue
        if require_question and not item.rstrip().endswith("?"):
            continue
        if _norm(item) in seen:
            continue
        target.append(item.strip())
        seen.add(_norm(item))
        added += 1
    return added


def _resolve(entry: dict) -> str | None:
    """Family that owns the variant id (the distiller's family field may be wrong)."""
    match = VARIANT_ID_RE.match(str(entry.get("variant", "")))
    return FAMILY_BY_PREFIX.get(match.group(1)) if match else None


def apply(paths: list[Path], write: bool = True) -> ApplyResult:
    result = ApplyResult()
    cards: dict[str, dict] = {}
    for path in sorted(paths):
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        for entry in data.get("sharpen") or []:
            family = _resolve(entry)
            if family is None or family not in heuristics.available():
                result.unresolved.append({**entry, "batch": path.stem})
                continue
            card = cards.setdefault(family, heuristics.load(family))
            variant = next((v for v in card["variants"] if v.get("id") == entry["variant"]), None)
            if variant is None:
                result.unresolved.append({**entry, "batch": path.stem})
                continue
            uid = entry.get("uid")
            examples = variant.setdefault("examples", [])
            if uid in examples:
                result.already += 1
                continue
            examples.append(uid)
            _extend(variant.setdefault("code_signals", []), entry.get("add_code_signals"), CAPS["code_signals"])
            _extend(variant.setdefault("questions", []), entry.get("add_questions"), CAPS["questions"],
                    require_question=True)
            _extend(variant.setdefault("false_positive_guards", []), entry.get("add_false_positive_guards"),
                    CAPS["false_positive_guards"])
            refs = variant.get("references") or []
            for url in entry.get("references") or []:
                if isinstance(url, str) and url.startswith("http") and url not in refs:
                    refs.append(url)
            if refs:
                variant["references"] = refs
            note = entry.get("note") or entry.get("attack_pattern")
            if note:
                variant.setdefault("incidents", []).append({"uid": uid, "note": " ".join(str(note).split())})
            result.applied += 1
            result.changed_families.add(family)
        # Curated files: new candidates already became variants (curation-log.md).
        for entry in [] if data.get("curated") else data.get("new") or []:
            result.new.append({**entry, "batch": path.stem})
    if write:
        for family in result.changed_families:
            dump(family, cards[family])
    return result


class _CardDumper(yaml.SafeDumper):
    pass


def _str_representer(dumper: yaml.SafeDumper, value: str):
    style = ">" if len(value) > 100 and "\n" not in value.rstrip("\n") else None
    if "\n" in value.rstrip("\n"):
        style = "|"
    return dumper.represent_scalar("tag:yaml.org,2002:str", value, style=style)


_CardDumper.add_representer(str, _str_representer)


def dump(family: str, card: dict) -> None:
    text = yaml.dump(card, Dumper=_CardDumper, sort_keys=False, allow_unicode=True, width=100)
    heuristics.family_path(family).write_text(text, encoding="utf-8")

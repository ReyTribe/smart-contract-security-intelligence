from scsi.knowledge.sources.alerts import DefimonSource, DeFiLlamaHacksSource
from scsi.knowledge.sources.audit_archive import AuditArchiveSource
from scsi.knowledge.sources.bounty_writeups import BountyWriteupsSource
from scsi.knowledge.sources.c4_reports import Code4renaReportsSource
from scsi.knowledge.sources.checklists import CyfrinChecklistSource
from scsi.knowledge.sources.contests import Code4renaSource, SherlockSource
from scsi.knowledge.sources.sherlock_contests import SherlockContestsSource
from scsi.knowledge.sources.incidents import DeFiHackLabsSource
from scsi.knowledge.sources.hackenproof import HackenProofSource
from scsi.knowledge.sources.immunefi_boosts import ImmunefiBoostsSource
from scsi.knowledge.sources.markdown_repos import (CyfrinSource, PashovSource, ShieldifyPdfSource, ShieldifySource,
                                                    SherlockReportsSource, ZellicSource)
from scsi.knowledge.sources.informal import InformalSource
from scsi.knowledge.sources.move_vuln_db import MoveVulnDbSource
from scsi.knowledge.sources.movebit import MoveBitSource
from scsi.knowledge.sources.oak import OakSource
from scsi.knowledge.sources.osv import OsvSource
from scsi.knowledge.sources.own_audits import OwnAuditsSource
from scsi.knowledge.sources.trailofbits import TrailOfBitsSource
from scsi.knowledge.sources.x23 import X23Source


# Default sync order: cheap, clean sources first.
SOURCES = {
    "cyfrin-checklist": CyfrinChecklistSource,
    "pashov": PashovSource,
    "shieldify": ShieldifySource,
    "shieldify-pdf": ShieldifyPdfSource,
    "cyfrin": CyfrinSource,
    "zellic": ZellicSource,
    "sherlock-reports": SherlockReportsSource,
    "trailofbits": TrailOfBitsSource,
    "informal": InformalSource,
    "audit-archive": AuditArchiveSource,
    "hackenproof": HackenProofSource,
    "movebit": MoveBitSource,  # before move-vuln-db: it owns the MoveBit reports the database also lists
    "move-vuln-db": MoveVulnDbSource,
    "oak": OakSource,
    "osv": OsvSource,
    "sherlock": SherlockSource,
    "sherlock-contests": SherlockContestsSource,
    "code4rena": Code4renaSource,
    "code4rena-reports": Code4renaReportsSource,
    "immunefi-boosts": ImmunefiBoostsSource,
    "defihacklabs": DeFiHackLabsSource,
    "defimon": DefimonSource,
    "bounty-writeups": BountyWriteupsSource,
    "defillama-hacks": DeFiLlamaHacksSource,
    "x23": X23Source,
    # Our own confirmed findings, read from ~/.scsi/targets (local only, never fetched from the web).
    "own-audits": OwnAuditsSource,
}

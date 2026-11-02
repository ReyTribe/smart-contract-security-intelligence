from scsi.knowledge.sources.checklists import CyfrinChecklistSource
from scsi.knowledge.sources.contests import Code4renaSource, SherlockSource
from scsi.knowledge.sources.incidents import DeFiHackLabsSource
from scsi.knowledge.sources.markdown_repos import (CyfrinSource, PashovSource, ShieldifyPdfSource, ShieldifySource,
                                                    SherlockReportsSource, ZellicSource)
from scsi.knowledge.sources.solodit import SoloditSource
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
    "sherlock": SherlockSource,
    "code4rena": Code4renaSource,
    "defihacklabs": DeFiHackLabsSource,
    "x23": X23Source,
    "solodit": SoloditSource,
}

from src.knowledge.sources.checklists import CyfrinChecklistSource
from src.knowledge.sources.contests import Code4renaSource, SherlockSource
from src.knowledge.sources.incidents import DeFiHackLabsSource
from src.knowledge.sources.markdown_repos import PashovSource, ShieldifySource
from src.knowledge.sources.solodit import SoloditSource
from src.knowledge.sources.x23 import X23Source


# Default sync order: cheap, clean sources first.
SOURCES = {
    "cyfrin-checklist": CyfrinChecklistSource,
    "pashov": PashovSource,
    "shieldify": ShieldifySource,
    "sherlock": SherlockSource,
    "code4rena": Code4renaSource,
    "defihacklabs": DeFiHackLabsSource,
    "x23": X23Source,
    "solodit": SoloditSource,
}

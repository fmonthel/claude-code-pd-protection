import sys
from pathlib import Path

# Make `hooks.common` importable from tests without installing the package.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

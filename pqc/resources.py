"""Where the stock policy profiles and scan rules live.

Installed from a wheel, they are inside the package. In a checkout they are
the `policy/` and `rules/` folders at the repository root. Neither depends on
the current folder.
"""

from pathlib import Path

_PACKAGE = Path(__file__).resolve().parent


def data_dir(name: str) -> Path:
    packaged = _PACKAGE / "_data" / name
    return packaged if packaged.is_dir() else _PACKAGE.parent / name

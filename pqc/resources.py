"""Where the stock policy profiles and scan rules live.

Installed from a wheel, they are inside the package. In a checkout they are
the `policy/` and `rules/` folders at the repository root. Neither depends on
the current folder.
"""

from pathlib import Path

_PACKAGE = Path(__file__).resolve().parent


def data_dir(name: str, checkout: str | None = None) -> Path:
    """`checkout` is the folder's path in a checkout when it differs from `name`."""
    packaged = _PACKAGE / "_data" / name
    return packaged if packaged.is_dir() else _PACKAGE.parent / (checkout or name)

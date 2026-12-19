"""Disposable homes keep all platform policy checks active during the trial."""
import os
from pathlib import Path
import tempfile
from unittest.mock import patch


def home(test):
    path = Path(test.enterContext(tempfile.TemporaryDirectory())).resolve()
    test.enterContext(patch.dict(os.environ, HOME=str(path), USERPROFILE=str(path)))
    return path


def alias(path, target):
    if os.name == "nt":
        # Junctions and hard links don't require Developer Mode or elevation.
        if target.is_dir():
            import _winapi
            _winapi.CreateJunction(str(target), str(path))
        else:
            path.hardlink_to(target)
    else:
        path.symlink_to(target)

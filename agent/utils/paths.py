import os
import sys


def get_app_dir() -> str:
    """Return folder containing the .exe (when frozen) or agent/ (when run from source)."""
    if getattr(sys, "frozen", False):
        return os.path.dirname(os.path.abspath(sys.executable))
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
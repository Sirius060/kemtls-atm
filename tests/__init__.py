"""讓 `python -m unittest discover tests` 在任何環境都找得到專案根目錄的模組（例如設了 PYTHONSAFEPATH 時）。"""
import pathlib
import sys

_ROOT = str(pathlib.Path(__file__).resolve().parent.parent)
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

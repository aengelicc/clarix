"""Pytest configuration — ensure backend/ is on sys.path so `app.*` imports resolve."""
import sys
from pathlib import Path

BACKEND = Path(__file__).resolve().parent.parent
if str(BACKEND) not in sys.path:
    sys.path.insert(0, str(BACKEND))

import pytest  # noqa: E402


@pytest.fixture(autouse=True)
def _own_data_dir(tmp_path_factory, monkeypatch):
    """Keep tests out of the real ~/.clarix folder."""
    from app.core.config import settings

    monkeypatch.setattr(settings, "data_dir", str(tmp_path_factory.mktemp("data")))

import sys
from pathlib import Path

# Project modules (agent.py, tools.py, ...) live at the repo root, not in
# a src/ layout, so tests need the root on sys.path. Also make sure a
# missing GROQ_API_KEY never breaks collection/import of any test module --
# every real API call is mocked in these tests.
sys.path.insert(0, str(Path(__file__).parent.parent))

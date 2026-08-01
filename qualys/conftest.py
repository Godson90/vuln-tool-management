"""Make the qualys_vm package importable in tests without setting PYTHONPATH."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "src"))

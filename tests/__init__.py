"""Tests import the unchanged standalone launcher modules from src/."""
from pathlib import Path
import sys
source_dir=str(Path(__file__).resolve().parents[1]/"src")
if source_dir not in sys.path:
    sys.path.insert(0,source_dir)

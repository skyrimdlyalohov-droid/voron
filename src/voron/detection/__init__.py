"""Detection package."""
from .synthetic import DEMO_TEMPLATES, build_synthetic_fragment, demo_event
from .yara_scanner import YaraScanner

__all__ = ["DEMO_TEMPLATES", "YaraScanner", "build_synthetic_fragment", "demo_event"]

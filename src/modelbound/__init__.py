"""baysoz-modelbound — offline AI model artifact forensic oracle.

Baysöz Labs <baysozlabs@proton.me>
"""

from modelbound.engine import run_selftest, scan_paths
from modelbound.model import ATTRIBUTION, ENGINE_NAME, ENGINE_VERSION

__all__ = ["ATTRIBUTION", "ENGINE_NAME", "ENGINE_VERSION", "run_selftest", "scan_paths"]

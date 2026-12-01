"""Offline self-test suites + the loopback mock target.

This package ships with the wheel so `poch demo` and `poch selftest` work from an
installed copy, not just from a git checkout. The suites load the mock target and
`scope.yaml` from this directory and write their evidence to a writable temp dir
(see `selftest_evidence_dir`), never into the install tree.
"""
from __future__ import annotations

import os
import tempfile


def selftest_evidence_dir(name: str) -> str:
    """A writable evidence directory for a self-test suite.

    Honors POCH_SELFTEST_EVIDENCE if set, otherwise uses the system temp dir, so
    running from a read-only installed package (site-packages) never fails or
    pollutes the install.
    """
    base = os.environ.get("POCH_SELFTEST_EVIDENCE") or os.path.join(
        tempfile.gettempdir(), "poch_selftest")
    return os.path.join(base, name)

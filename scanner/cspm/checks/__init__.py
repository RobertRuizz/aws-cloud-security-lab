"""Each module exposes run(session) -> list[Finding]."""
from . import iam, logging_checks, network, s3

ALL_CHECK_MODULES = [iam, s3, logging_checks, network]

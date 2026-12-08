"""The Finding: one result of one check against one resource."""
from dataclasses import asdict, dataclass

SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}


@dataclass
class Finding:
    control_id: str  # key into frameworks.CONTROLS, e.g. "CIS-5.2"
    resource: str    # what was checked, e.g. "sg-0abc (cloudsec-lab-app)"
    status: str      # "PASS" or "FAIL"
    detail: str      # human-readable evidence for this result

    def to_dict(self, controls):
        """Merge the finding with its control metadata for reporting."""
        control = controls[self.control_id]
        return {**asdict(self), **control}

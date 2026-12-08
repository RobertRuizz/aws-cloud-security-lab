"""Logging checks: CloudTrail coverage."""
from ..models import Finding


def run(session):
    ct = session.client("cloudtrail")
    trails = ct.describe_trails(includeShadowTrails=False)["trailList"]
    good = []
    for trail in trails:
        if not trail.get("IsMultiRegionTrail"):
            continue
        if ct.get_trail_status(Name=trail["TrailARN"]).get("IsLogging"):
            good.append(trail["Name"])
    if good:
        return [Finding("CIS-3.1", "account", "PASS", f"Logging multi-Region trail(s): {', '.join(good)}")]
    return [Finding("CIS-3.1", "account", "FAIL",
                    f"{len(trails)} trail(s) found, none multi-Region and logging")]

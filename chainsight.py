"""chainsight.py will use 8 classification methods.

Methods:
    M1: by CVSS (vulnerability severity)
    M2: by EPSS (exploit probability)
    M3: by KEV  (confirmed exploitation)
    M4: by combining CVSS + EPSS + KEV
    M5: by combining CVSS + EPSS + KEV and asset criticality
    M6: by conventional prioritization based on attack graphs (attack vectors analysis)
    M7: by combining M5 + ChainSight
    M8: by combining M6 + ChainSight
"""
import csv
from pathlib import Path

# example file to implement the csv import and parsing.
EXAMPLE = Path(__file__).parent / "examples" / "mock.csv"

# asset criticality labels used in the CSV, converted to M5 weights
CRITICALITY = {"high": 3, "medium": 2, "low": 1}


def to_float(text):
    """Convert a CSV number to float."""
    return float(text.strip().replace(",", "."))


def criticality(text):
    """Convert criticality label to an M5 weight (see CRITICALITY)."""
    label = text.strip().lower()
    if label not in CRITICALITY:
        raise ValueError(f"Unknown criticality {text!r}; expected one of: {', '.join(CRITICALITY)}")
    return CRITICALITY[label]


def read_vulns(path):
    """Read vulnerabilities from a CSV file."""
    vulns = []
    # utf-8-sig: ignores the invisible marker Excel adds at the start of CSV files
    with open(path, newline="", encoding="utf-8-sig") as f:
        # I used DictReader to make each row a dict keyed by the header.
        for row in csv.DictReader(f, delimiter=","):
            vulns.append({
                "cve": row["cve"].strip(),
                "cvss": to_float(row["cvss"]),
                "epss": to_float(row["epss"]),
                "kev": row["kev"].strip().lower() == "yes",
                "asset": criticality(row["criticality"]),
            })
    return vulns


VULNS = read_vulns(EXAMPLE)


def rank(vulns, key):
    """return a list of CVEs sorted by the given key"""
    return [v["cve"] for v in sorted(vulns, key=key, reverse=True)]


# M4 is based on the VMC (Vulnerability Management Chaining) decision tree from:
#   N. Shimizu and M. Hashimoto, "Vulnerability Management Chaining: An Integrated
#   Framework for Efficient Cybersecurity Risk Prioritization", IEEE Access, vol. 14, 2026.
EPSS_THRESHOLD = 0.088   # below this, exploitation is considered unlikely
CVSS_THRESHOLD = 7.0     # 7.0 and above : high or critical CVSS severity

# I convert M4 categories as numbers so that M5 can multiply them
CATEGORIES = {4: "Critical", 3: "High", 2: "Monitor", 1: "Defer"}


def category(v):
    """M4: place a vulnerability in a VMC category.
    Returns the category number (see CATEGORIES) :
    1. Not exploited (not listed on KEV) and unlikely to be (EPSS) -> Defer
    2. Exploited or likely, but not severe (CVSS) -> Monitor
    3. Severe and likely exploited, but not in KEV -> High
    4. Severe and confirmed exploited (listed on KEV) -> Critical
    """
    if not v["kev"] and v["epss"] < EPSS_THRESHOLD:
        return 1
    if v["cvss"] < CVSS_THRESHOLD:
        return 2
    return 4 if v["kev"] else 3


def contextual_score(v):
    """M5: reuse M4 category but weight it by asset criticality, from 1 to 12."""
    return category(v) * v["asset"]

print("M1 :", rank(VULNS, lambda v: v["cvss"]))
print("M2 :", rank(VULNS, lambda v: v["epss"]))
print("M3 :", rank(VULNS, lambda v: v["kev"]))
print("M4 :", rank(VULNS, lambda v: (category(v), v["cvss"], v["epss"])))
print("M5 :", rank(VULNS, lambda v: (contextual_score(v), v["cvss"], v["epss"])))
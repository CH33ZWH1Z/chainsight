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
from math import prod

# example file to implement the csv import and parsing.
EXAMPLE = Path(__file__).parent / "examples" / "mock.csv"
CHAINS_FILE = Path(__file__).parent / "examples" / "chains.csv"
BUDGETS = (1, 2, 3)

# asset criticality labels used in the CSV, converted to M5 weights
CRITICALITY = {"high": 3, "medium": 2, "low": 1}

# M4 is based on the VMC (Vulnerability Management Chaining) decision tree from:
#   N. Shimizu and M. Hashimoto, "Vulnerability Management Chaining: An Integrated
#   Framework for Efficient Cybersecurity Risk Prioritization", IEEE Access, vol. 14, 2026.
EPSS_THRESHOLD = 0.088   # below this, exploitation is considered unlikely
CVSS_THRESHOLD = 7.0     # 7.0 and above : high or critical CVSS severity

# I convert M4 categories as numbers so that M5 can multiply them
CATEGORIES = {4: "Critical", 3: "High", 2: "Monitor", 1: "Defer"}

# for M7, i set a weight for linked CVEs
LAMBDA = 1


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
                "vector": row["vector"].strip()
            })
    return vulns


def rank(vulns, key):
    """return a list of CVEs sorted by the given key"""
    return [v["cve"] for v in sorted(vulns, key=key, reverse=True)]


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


def read_paths(path):
    """Read attack paths from a CSV file.
    One path per row, CVEs in exploitation order.

    The chain name is skipped and empty cells are ignored so paths can have any length.
    """
    with open(path, newline="", encoding="utf-8-sig") as f:
        rows = list(csv.reader(f))
    # rows[0] is the header
    return [tuple(cell.strip() for cell in row[1:] if cell.strip()) for row in rows[1:]]


def interruption_rate(ranking, paths, budget):
    """Percentage of attack paths interrupted when the first budget CVEs are fixed.

    A path is interrupted when one of its CVEs is fixed.
    The attacker need every step of the chain.
    """
    fixed = set(ranking[:budget])
    # keep the paths that contain at least one fixed CVE
    interrupted = [path for path in paths if any(cve in fixed for cve in path)]
    return 100 * len(interrupted) / len(paths)


def minimum_fixes(ranking, paths):
    """Smallest number of fixes following the ranking that interrupt every path."""
    # try 1 fix, then 2, then 3, (...) and stop when there is a first budget that reaches 100%
    for n in range(1, len(ranking) + 1):
        if interruption_rate(ranking, paths, n) == 100:
            return n
    # no budget reaches 100%: some path contains no ranked CVE, so it can never be interrupted
    return None

def linked_cves(cve, chains):
    """CVEs right before or right after `cve` in any ChainSight chain."""
    linked = set()
    for chain in chains:
        # consecutive steps: ("A", "B", "C") -> ("A", "B"), ("B", "C")
        for a, b in zip(chain, chain[1:]):
            if cve == a:
                linked.add(b)
            elif cve == b:
                linked.add(a)
    return linked


def chain_score(v, by_cve, chains):
    """M7: M5 score of the CVE + LAMBDA x the M5 scores of the CVEs chained with it.

    If linked cve absent from the scan, they are ignored.
    """
    linked = linked_cves(v["cve"], chains)
    return contextual_score(v) + LAMBDA * sum(contextual_score(by_cve[c]) for c in linked if c in by_cve)


def role(v):
    """M6: what the CVE does in the graph, read off its CVSS vector.

    "entry":      remote, no auth (AV:N, PR:N) -> limited local access
    "escalation": needs limited local access (AV:L, PR:L) -> admin
    None:         everything else, or impact too low (C and I not High)
    """
    # "CVSS:3.1/AV:N/AC:L/..." -> {"AV": "N", "AC": "L", ...}; [1:] skips "CVSS:3.1"
    metrics = dict(part.split(":") for part in v["vector"].split("/")[1:])
    if metrics.get("C") != "H" or metrics.get("I") != "H":
        return None
    if metrics.get("AV") == "N" and metrics.get("PR") == "N":
        return "entry"
    if metrics.get("AV") == "L" and metrics.get("PR") == "L":
        return "escalation"
    return None


def chain_roles(roles, chains):
    """M8: fill in the M6 roles with ChainSight.

    CVE with no role from CVSS = entry if it starts a chain, escalation otherwise.
    """
    completed = dict(roles)   #copy: M6 roles stay unchanged
    for chain in chains:
        for position, cve in enumerate(chain):
            # only CVEs found in the scan, and only those M6 could not place
            if cve in completed and completed[cve] is None:
                completed[cve] = "entry" if position == 0 else "escalation"
    return completed


def at_least_one(probabilities):
    """OR: chance at least one of the independent events happens."""
    return 1 - prod(1 - p for p in probabilities)


def goal_probability(vulns, roles, fixed=None):
    """P(goal): odds the attacker gets admin.

    Each CVE's exploit prob = its EPSS score; the fixed one = 0.
    Ref: Noel, Jajodia, Wang, Singhal, "Measuring Security Risk of Networks
    Using Attack Graphs".
    """
    p = {v["cve"]: 0.0 if v["cve"] == fixed else v["epss"] for v in vulns}
    # OR: at least one entry gives limited local access
    access = at_least_one(p[c] for c, r in roles.items() if r == "entry")
    # AND: an escalation needs that access
    return at_least_one(p[c] * access for c, r in roles.items() if r == "escalation")


def risk_reduction(v, vulns, roles):
    """M6 and M8: how much P(goal) drops when this CVE is fixed."""
    return goal_probability(vulns, roles) - goal_probability(vulns, roles, fixed=v["cve"])

VULNS = read_vulns(EXAMPLE)

# vulns. indexed by CVE ID.
BY_CVE = {v["cve"]: v for v in VULNS}

# reference attack paths used for evaluation.
CHAINS = read_paths(CHAINS_FILE)

# for M6 roles are deduced from CVSS vectors only
# for M8, it's completed with ChainSight
ROLES_M6 = {v["cve"]: role(v) for v in VULNS}
ROLES_M8 = chain_roles(ROLES_M6, CHAINS)

RANKINGS = {
    "M1": rank(VULNS, lambda v: v["cvss"]),
    "M2": rank(VULNS, lambda v: v["epss"]),
    "M3": rank(VULNS, lambda v: v["kev"]),
    "M4": rank(VULNS, lambda v: (category(v), v["cvss"], v["epss"])),
    "M5": rank(VULNS, lambda v: (contextual_score(v), v["cvss"], v["epss"])),
    "M6": rank(VULNS, lambda v: (risk_reduction(v, VULNS, ROLES_M6), v["cvss"], v["epss"])),
    "M7": rank(VULNS, lambda v: (chain_score(v, BY_CVE, CHAINS), v["cvss"], v["epss"])),
    "M8": rank(VULNS, lambda v: (risk_reduction(v, VULNS, ROLES_M8), v["cvss"], v["epss"])),
}

for method, ranking in RANKINGS.items():
    print(method, ":", ranking)

for method, ranking in RANKINGS.items():
    rates = ", ".join(f"B{b}={interruption_rate(ranking, CHAINS, b):.1f}%" for b in BUDGETS)
    print(f"{method}: {rates}, minimum fixes: {minimum_fixes(ranking, CHAINS)}")

# gain from ChainSight, method with ChainSight - the same method without it
for with_cs, without_cs in (("M7", "M5"), ("M8", "M6")):
    for b in BUDGETS:
        gain = interruption_rate(RANKINGS[with_cs], CHAINS, b) - interruption_rate(RANKINGS[without_cs], CHAINS, b)
        print(f"Gain {with_cs} - {without_cs}, B{b}: {gain:+.1f} points")
        
# TODO : Export CSV / Compare results / command lines / get data if missing from csv / adapt to tenable / make very basic web ui / export docstrings and make readme
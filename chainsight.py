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
from datetime import datetime
import argparse
import json
import re
import time
import urllib.request

# settings saved by the config command
CONFIG_FILE = Path(__file__).parent / "config.json"
# default output folder
DEFAULT_OUTPUT = Path(__file__).parent / "results"
# name of the ChainSight file looked for next to the vulnerability file
CHAINS_NAME = "chains.csv"
BUDGETS = (1, 2, 3)

# asset criticality labels used in the CSV, converted to M5 weights
CRITICALITY = {"high": 3, "medium": 2, "low": 1}
# used when a host criticality is unknown (not in the scan, not in assets.csv)
DEFAULT_CRITICALITY = "medium"

#regex for cve pattern
CVE_PATTERN = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)

# M4 is based on the VMC (Vulnerability Management Chaining) decision tree from:
#   N. Shimizu and M. Hashimoto, "Vulnerability Management Chaining: An Integrated
#   Framework for Efficient Cybersecurity Risk Prioritization", IEEE Access, vol. 14, 2026.
EPSS_THRESHOLD = 0.088   # below this, exploitation is considered unlikely
CVSS_THRESHOLD = 7.0     # 7.0 and above : high or critical CVSS severity

# I convert M4 categories as numbers so that M5 can multiply them
CATEGORIES = {4: "Critical", 3: "High", 2: "Monitor", 1: "Defer"}

# for M7, i set a weight for linked CVEs
LAMBDA = 1
# online sources for the data a scan does not contain
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss?limit=100&cve="
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId="
# seconds between NVD requests: the NVD allows 5 requests per 30 seconds without an API key
NVD_DELAY = 6


def to_float(text):
    """Convert a CSV number to float."""
    return float(text.strip().replace(",", "."))


def criticality(text):
    """Convert criticality label to an M5 weight (see CRITICALITY)."""
    label = text.strip().lower()
    if label not in CRITICALITY:
        raise ValueError(f"Unknown criticality {text!r}; expected one of: {', '.join(CRITICALITY)}")
    return CRITICALITY[label]


def optional_float(text):
    """Number from a CSV cell, or None if the cell is empty or missing."""
    return to_float(text) if text else None


def read_assets(path):
    """Read assets.csv"""
    with open(path, newline="", encoding="utf-8-sig") as f:
        return {row["host"].strip(): criticality(row["criticality"]) for row in csv.DictReader(f)}


def read_vulns(path, assets):
    """Read vulnerabilities from a CSV file.
    For missing data (cvss, epss, kev, vector), it is set to None.
    For criticality: from the scan, else from assets.csv, else DEFAULT_CRITICALITY"""
    vulns = {}
    unknown_hosts = set() # hosts that their criticality is unknown
    # Tenable "Plugin Output" cells can exceed the csv module's default size limit
    csv.field_size_limit(10**8)
    # utf-8-sig: ignores the invisible marker Excel adds at the start of CSV files
    with open(path, newline="", encoding="utf-8-sig") as f:
        for raw in csv.DictReader(f, delimiter=","):
            row = {key.strip().lower(): (value or "").strip() for key, value in raw.items() if key}
            tenable = "plugin id" in row
            host = row.get("host") or "unknown host"
            for cve in CVE_PATTERN.findall(row.get("cve", "")):
                cve = cve.upper()
                if (host, cve) in vulns:
                    continue
                if row.get("criticality"):
                    asset = criticality(row["criticality"])
                elif host in assets:
                    asset = assets[host]
                else:
                    asset = CRITICALITY[DEFAULT_CRITICALITY]
                    unknown_hosts.add(host)
                vulns[(host, cve)] = {
                    "host": host,
                    "cve": cve,
                    "cvss": None if tenable else optional_float(row.get("cvss")),
                    "epss": optional_float(row.get("epss")),
                    "kev": row["kev"].lower() == "yes" if row.get("kev") else None,
                    "vector": row.get("vector") or None,
                    "asset": asset,
                }
    if unknown_hosts:
        print(f"Warning: unknown criticality for {', '.join(sorted(unknown_hosts))}: "
              f"{DEFAULT_CRITICALITY} used. Give it with --assets assets.csv")
    print(f"Read: {len(vulns)} vulnerabilities on {len({h for h, _ in vulns})} host(s)")
    return list(vulns.values())


def fetch_json(url):
    """Download a URL and decode its JSON content."""
    request = urllib.request.Request(url, headers={"User-Agent": "ChainSight"})
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.load(response)


def fetch_kev():
    """CVE IDs listed in KEV."""
    return {v["cveID"] for v in fetch_json(KEV_URL)["vulnerabilities"]}


def fetch_epss(cves):
    """EPSS score of each CVE (100 CVE/request)."""
    scores = {}
    for i in range(0, len(cves), 100):
        for item in fetch_json(EPSS_URL + ",".join(cves[i:i + 100]))["data"]:
            scores[item["cve"]] = float(item["epss"])
    return scores


def fetch_cvss(cve):
    """CVSS base score and vector of a CVE from the NVD
    Returns (None, None) if the NVD has no CVSS for this CVE.
    """
    metrics = fetch_json(NVD_URL + cve)["vulnerabilities"][0]["cve"].get("metrics", {})
    for version in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        if metrics.get(version):
            entry = sorted(metrics[version], key=lambda m: m["type"] != "Primary")[0]
            return entry["cvssData"]["baseScore"], entry["cvssData"]["vectorString"]
    return None, None


def fill_missing(vulns):
    """Fetch the data the scan does not contain: KEV, EPSS, CVSS and vector."""
    def missing(key):
        """CVE ID value for `key` is still unknown."""
        return sorted({v["cve"] for v in vulns if v[key] is None})

    try:
        if missing("kev"):
            print("Fetching KEV...")
            kev = fetch_kev()
            for v in vulns:
                if v["kev"] is None:
                    v["kev"] = v["cve"] in kev
        if missing("epss"):
            print("Fetching EPSS...")
            epss = fetch_epss(missing("epss"))
            for v in vulns:
                if v["epss"] is None:
                    v["epss"] = epss.get(v["cve"])
    except OSError as error:
        raise SystemExit(f"Error: cannot reach CISA or FIRST ({error}). Check the Internet connection.")

    # the NVD answers one CVE at a time, with a pause between requests
    todo = sorted(set(missing("cvss")) | set(missing("vector")))
    if todo:
        print(f"Fetching CVSS: {len(todo)} CVEs, about {len(todo) * NVD_DELAY // 60 + 1} min...")
    nvd = {}
    for n, cve in enumerate(todo, 1):
        if n > 1:
            time.sleep(NVD_DELAY)
        try:
            nvd[cve] = fetch_cvss(cve)
        except (OSError, ValueError, KeyError, IndexError):
            nvd[cve] = (None, None)   # not found or NVD unreachable: default below
        print(f"  {n}/{len(todo)} {cve}")
    for v in vulns:
        score, vector = nvd.get(v["cve"], (None, None))
        if v["cvss"] is None:
            v["cvss"] = score
        if v["vector"] is None:
            v["vector"] = vector

    # scores still unknown: 0, so the CVE goes to the bottom of the rankings
    incomplete = sorted({v["cve"] for v in vulns if v["cvss"] is None or v["epss"] is None})
    for v in vulns:
        if v["cvss"] is None:
            v["cvss"] = 0.0
        if v["epss"] is None:
            v["epss"] = 0.0
    if incomplete:
        print(f"Warning: CVSS or EPSS not found for {len(incomplete)} CVE(s), set to 0: {', '.join(incomplete)}")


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
    # no vector (not found anywhere): no role in the graph
    if not v["vector"]:
        return None
    # "CVSS:3.1/AV:N/AC:L/..." -> {"AV": "N", "AC": "L", ...}
    # works with or without the "CVSS:3.x" prefix (CVSS v2 vectors have none)
    metrics = dict(part.split(":", 1) for part in v["vector"].split("/") if ":" in part)
    metrics.pop("CVSS", None)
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


def write_csv(path, rows):
    path.parent.mkdir(exist_ok=True)   # create the folder if needed
    with open(path, "w", newline="", encoding="utf-8-sig") as f:
        csv.writer(f).writerows(rows)
    print(f"Created: {path}")


def results_rows(vulns, rankings):
    """One row per CVE: its data, each method, score and its rank in each method."""
    header = ["host", "cve", "cvss", "epss", "kev", "asset", "M4 category", "M5 score",
              "M6 risk reduction", "M7 score", "M8 risk reduction"]
    header += [f"{method} rank" for method in rankings]
    rows = [header]
    for v in vulns:
        row = [v["host"], v["cve"], v["cvss"], v["epss"], v["kev"], v["asset"],
               CATEGORIES[v["category"]], v["m5"], v["m6"], v["m7"], v["m8"]]
        row += [ranking.index(v["cve"]) + 1 for ranking in rankings.values()]
        rows.append(row)
    return rows


def evaluation_rows(rankings, paths, budgets):
    """One row per method for rates and minimum fixes, then the ChainSight gains."""
    rows = [["method"] + [f"B{b} (%)" for b in budgets] + ["minimum fixes"]]
    for method, ranking in rankings.items():
        rates = [round(interruption_rate(ranking, paths, b), 1) for b in budgets]
        rows.append([method] + rates + [minimum_fixes(ranking, paths)])
    for with_cs, without_cs in (("M7", "M5"), ("M8", "M6")):
        gains = [round(interruption_rate(rankings[with_cs], paths, b)
                       - interruption_rate(rankings[without_cs], paths, b), 1) for b in budgets]
        rows.append([f"Gain {with_cs} - {without_cs} (points)"] + gains + [""])
    return rows

def load_config():
    """Saved settings, or empty dict if config has never run."""
    if CONFIG_FILE.exists():
        return json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
    return {}


def safe_name(text):
    """Text usable in a file name"""
    return re.sub(r"[^\w.-]", "_", text)


def analyze(host, vulns, chains_file, output_dir, source_name):
    """Run every method on one vulnerability file, export the results to CSV and print them."""
    print(f"\n=== Host {host}: {len(vulns)} vulnerabilities ===")

    # vulns. indexed by CVE ID.
    by_cve = {v["cve"]: v for v in vulns}

    # reference attack paths used for evaluation.
    # without a ChainSight file: M7 = M5, M8 = M6 and nothing to evaluate
    chains = read_paths(chains_file) if chains_file.exists() else []
    if not chains:
        print(f"Warning: no {CHAINS_NAME} found, so M7 = M5, M8 = M6 and no evaluation.")

    # for M6 roles are deduced from CVSS vectors only
    # for M8, it's completed with ChainSight
    roles_m6 = {v["cve"]: role(v) for v in vulns}
    roles_m8 = chain_roles(roles_m6, chains)

    # compute for ranking and for the export
    for v in vulns:
        v["category"] = category(v) # M4
        v["m5"] = contextual_score(v) # M5
        v["m6"] = risk_reduction(v, vulns, roles_m6) # M6
        v["m7"] = chain_score(v, by_cve, chains) # M7
        v["m8"] = risk_reduction(v, vulns, roles_m8) # M8

    rankings = {
        "M1": rank(vulns, lambda v: v["cvss"]),
        "M2": rank(vulns, lambda v: v["epss"]),
        "M3": rank(vulns, lambda v: v["kev"]),
        "M4": rank(vulns, lambda v: (v["category"], v["cvss"], v["epss"])),
        "M5": rank(vulns, lambda v: (v["m5"], v["cvss"], v["epss"])),
        "M6": rank(vulns, lambda v: (v["m6"], v["cvss"], v["epss"])),
        "M7": rank(vulns, lambda v: (v["m7"], v["cvss"], v["epss"])),
        "M8": rank(vulns, lambda v: (v["m8"], v["cvss"], v["epss"])),
    }

    # file names: scan name + host + date and time, so each host and run keeps its own results
    stamp = f"{source_name}_{safe_name(host)}_{datetime.now():%Y-%m-%d_%H-%M-%S}"
    write_csv(output_dir / f"results_{stamp}.csv", results_rows(vulns, rankings))
    if chains:
        write_csv(output_dir / f"evaluation_{stamp}.csv", evaluation_rows(rankings, chains, BUDGETS))

    for method, ranking in rankings.items():
        print(method, ":", ranking)

    # evaluation needs attack paths: skipped without a ChainSight file
    if not chains:
        return

    for method, ranking in rankings.items():
        rates = ", ".join(f"B{b}={interruption_rate(ranking, chains, b):.1f}%" for b in BUDGETS)
        print(f"{method}: {rates}, minimum fixes: {minimum_fixes(ranking, chains)}")

    # gain from ChainSight, method with ChainSight - the same method without it
    for with_cs, without_cs in (("M7", "M5"), ("M8", "M6")):
        for b in BUDGETS:
            gain = interruption_rate(rankings[with_cs], chains, b) - interruption_rate(rankings[without_cs], chains, b)
            print(f"Gain {with_cs} - {without_cs}, B{b}: {gain:+.1f} points")


def cmd_config(args):
    """config command: save the input and output folders, then show the settings."""
    config = load_config()
    for key in ("input", "output"):
        folder = getattr(args, key)
        if folder:
            # absolute path, so it still work when launched from another folder
            config[key] = str(Path(folder).expanduser().resolve())
    CONFIG_FILE.write_text(json.dumps(config, indent=2), encoding="utf-8")
    print(f"Input folder:  {config.get('input', '(not set)')}")
    print(f"Output folder: {config.get('output', f'(not set: {DEFAULT_OUTPUT})')}")


def cmd_run(args):
    """run command: analyze the given file, or the most recent CSV in the input folder."""
    config = load_config()
    if args.file:
        vulns_file = Path(args.file)
    elif "input" in config:
        # most recent CSV of the input folder, except the ChainSight file
        candidates = [p for p in Path(config["input"]).glob("*.csv") if p.name != CHAINS_NAME]
        if not candidates:
            raise SystemExit(f"Error: no vulnerability CSV in {config['input']}")
        vulns_file = max(candidates, key=lambda p: p.stat().st_mtime)
    else:
        raise SystemExit("Error: give a file, or set an input folder first: config --input FOLDER")
    if not vulns_file.is_file():
        raise SystemExit(f"Error: file not found: {vulns_file}")

    # ChainSight file: --chains if given, otherwise chains.csv next to the vulnerability file
    chains_file = Path(args.chains) if args.chains else vulns_file.parent / CHAINS_NAME
    output_dir = Path(config.get("output", DEFAULT_OUTPUT))
    assets = read_assets(Path(args.assets)) if args.assets else {}

    print(f"File: {vulns_file}")
    vulns = read_vulns(vulns_file, assets)

    # complete what the scan does not contain.
    fill_missing(vulns)

    # one analysis per host: attack chains and rankings only make sense inside one machine
    by_host = {}
    for v in vulns:
        by_host.setdefault(v["host"], []).append(v)
    for host, host_vulns in by_host.items():
        analyze(host, host_vulns, chains_file, output_dir, vulns_file.stem)

def main():
    """Read the command line and call the matching command."""
    parser = argparse.ArgumentParser(description="ChainSight: compare 8 vulnerability prioritization methods.")
    commands = parser.add_subparsers(dest="command", required=True)

    config = commands.add_parser("config", help="set the input and output folders")
    config.add_argument("--input", help="folder where vulnerability CSV files are dropped")
    config.add_argument("--output", help="folder where results are written")
    config.set_defaults(action=cmd_config)

    run = commands.add_parser("run", help="analyze a vulnerability CSV file")
    run.add_argument("file", nargs="?", help="CSV to analyze (default: most recent CSV of the input folder)")
    run.add_argument("--chains", help=f"ChainSight file (default: {CHAINS_NAME} next to the CSV)")
    run.add_argument("--assets", help="criticality of each host (CSV columns: host, criticality)")
    run.set_defaults(action=cmd_run)

    args = parser.parse_args()
    args.action(args)



# run main() only when this file is launched directly, not when it is imported
if __name__ == "__main__":
    main()

# TODO : adapt to tenable / export docstrings and make readme

# limitations
# The input CSV must already contain: cve, cvss, vector, epss, kev, criticality.
# to code eventually : fetch missing CVSS (NVD), EPSS (FIRST) and KEV (CISA) data automatically.
# to code eventually : web interface.
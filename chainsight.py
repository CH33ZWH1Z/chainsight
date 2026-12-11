"""chainsight.py will use 8 classification methods.

Methods:
    M1: by CVSS (vulnerability severity)
    M2: by EPSS (exploit probability)
    M3: by KEV  (confirmed exploitation)
    M4: by combining CVSS + EPSS + KEV
    M5: by combining CVSS + EPSS + KEV and asset criticality (based on risk)
    M6: by conventional prioritization based on attack graphs (attack vectors analysis)
    M7: by combining M5 + ChainSight
    M8: by combining M6 + ChainSight
"""
# data stub for development
# this list will be replaced by a CSV file in a later step.
VULNS = [
    {"cve": "CVE-2021-41773", "cvss": 9.8,  "epss": 0.99992, "kev": True},
    {"cve": "CVE-2021-42013", "cvss": 9.8,  "epss": 0.99964, "kev": True},
    {"cve": "CVE-2021-44228", "cvss": 10.0, "epss": 0.99999, "kev": True},
    {"cve": "CVE-2022-2588",  "cvss": 7.8,  "epss": 0.05871, "kev": False},
]


def rank(vulns, key):
    """return a list of CVEs sorted by the given key"""
    return [v["cve"] for v in sorted(vulns, key=key, reverse=True)]


print("M1 :", rank(VULNS, lambda v: v["cvss"]))
print("M2 :", rank(VULNS, lambda v: v["epss"]))
print("M3 :", rank(VULNS, lambda v: v["kev"])) 
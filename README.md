# ChainSight
### PoC : Comparison of Vulnerability Prioritization Methods

How can a security team decide which vulnerabilities to patch first when it can't patch all at once?
ChainSight will take the vulnerability scan data (like Tenable/Nessus in CSV), prioritize CVEs based on 8 criteria, and return the results in CSV format.

![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-3776AB?logo=python&logoColor=white)
![No dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)
![Proof of concept](https://img.shields.io/badge/status-proof%20of%20concept-orange)
---
## Why compare methods?
The majority of the scoring systems evaluate each CVE separately. The attackers use them together. A minor local vulnerability may turn out to be more important than a major one when all attack paths go through it:
```mermaid
flowchart LR
    A([Attacker]) --> B["CVE-2021-41773<br>CVSS 9.8"]
    A --> C["CVE-2021-42013<br>CVSS 9.8"]
    A --> D["CVE-2021-44228<br>CVSS 10.0"]
    B --> E["CVE-2022-2588<br>CVSS 7.8"]
    C --> E
    D --> E
    E --> F([Admin rights])
```
In this example, the CVE-2022-2588 has the least score but mitigating this alone would stop all the three attack vectors. Methods that ignore these links rank it last.

## Quick start

Uses Python 3.9+. No setup needed.

```bash
python chainsight.py run examples/mock.csv
```

It reproduces the example case: 4 CVEs, 3 exploitation chains, all 8 techniques and analysis.

## Usage

### Analyze a scan

```bash
python chainsight.py run SCAN.csv --assets assets.csv
```

| Option | Required | Description |
|---|:---:|---|
| `SCAN.csv` | No* | The scan to analyze. *Without it, the most recent CSV of the input folder is used |
| `--assets FILE` | No | Criticality of each host. Without it, every host is `medium` |
| `--chains FILE` | No | Exploitation chains. Default: `chains.csv` next to the scan, if it exists |

### Set the input and output folders (once)

```bash
python chainsight.py config --input ~/scans --output ~/scans/results
python chainsight.py run # analyzes the most recent CSV of ~/scans
```

Without `config`, results go to the `results/` folder of the project.

## Input files

### The scan (required)

Either a **Tenable/Nessus CSV export**, as is, or a CSV in the project's own format.
Only a `CVE` column is required; everything else is optional.

| Column | Used for | If missing |
|---|---|---|
| `cve` | CVE IDs (several per cell allowed) | Row skipped |
| `host` | Groups CVEs by machine | `unknown host` |
| `cvss`, `vector` | Severity and attack graph | Fetched from the NVD |
| `epss` | Probability of exploitation | Fetched from FIRST |
| `kev` (`Yes`/`No`) | Known exploitation | Fetched from CISA |
| `criticality` (`High`/`Medium`/`Low`) | Asset importance | Taken from `--assets`, else `medium` |

Column names are not case-sensitive; for example, both `CVE` (Tenable) and `cve` can be used.
A duplicate CVE on a host (port or plugin) will be counted once only.
Refer to the file [`examples/mock.csv`](examples/mock.csv).

### `assets.csv` (optional)

How important each machine is to the organization. Only the user knows this: a scanner cannot.

```csv
host,criticality
192.168.108.15,High
192.168.56.101,Medium
```

See [`examples/assets.csv`](examples/assets.csv).

### `chains.csv` (optional)

Known exploitation chains: one chain per row, CVEs in exploitation order. The first column is a name.

A chain is used for a host only if all its CVEs are found on that host.

```csv
chain,first,second
C1,CVE-2021-41773,CVE-2022-2588
```

See [`examples/chains.csv`](examples/chains.csv) and the [FAQ](#why-cant-chainsight-build-chainscsv-by-itself).

## Output files

One set of files per host, in the output folder:

| File | Content |
|---|---|
| `results_<scan>_<host>_<date>.csv` | One row per CVE: its data, each method's score and its rank in each method |
| `evaluation_<scan>_<host>_<date>.csv` | Only with chains: share of attack paths interrupted for 1, 2 and 3 fixes, minimum number of fixes, and ChainSight's gain |

## The 8 methods

| ID | Method | Ranks CVEs by |
|:---:|---|---|
| M1 | CVSS | Severity (0 to 10) |
| M2 | EPSS | Probability of exploitation in the next 30 days (0 to 1) |
| M3 | KEV | Confirmed exploitation (in CISA's catalog or not) |
| M4 | CVSS + EPSS + KEV | VMC decision tree [1]: Critical, High, Monitor, Defer |
| M5 | M4 + asset criticality | M4 category × asset criticality (1 to 12) |
| M6 | Attack graph [2] | How much fixing the CVE lowers the attacker's chance of getting admin rights |
| M7 | M5 + ChainSight | M5 score + the M5 scores of the CVEs chained with it |
| M8 | M6 + ChainSight | M6, with the graph completed by the chains |

**Ties:** M1 to M3 keep the order of the scan; M4 to M8 are broken by CVSS, then EPSS.

<details>
<summary>How M4 and M6 work</summary>

**M4 – VMC decision tree**

1. Not in KEV and EPSS < 0.088 → **Defer**
2. Otherwise, CVSS < 7.0 → **Monitor**
3. Otherwise, in KEV → **Critical**, else → **High**

**M6 – Attack graph**

Each CVE gets a role from its CVSS vector:

- **Entry**: remote, no account needed (`AV:N`, `PR:N`) → gives limited local access
- **Escalation**: needs limited local access (`AV:L`, `PR:L`) → gives admin rights
- Only CVEs with high confidentiality and integrity impact (`C:H`, `I:H`) get a role

With p = EPSS, the chance of reaching admin rights is:

`P(goal) = OR over escalations of [ p(escalation) × OR over entries of p(entry) ]`, where `OR(p1, p2…) = 1 − (1 − p1)(1 − p2)…`

Each CVE is ranked by how much P(goal) drops when it is fixed (its p set to 0).

</details>

## Example results

With [`examples/mock.csv`](examples/mock.csv) and its 3 chains:

| Methods | 1 fix | 2 fixes | 3 fixes | Fixes needed to block all paths |
|---|:---:|:---:|:---:|:---:|
| M1–M5 | 33.3% | 66.7% | 100% | 3 |
| **M6–M8** | **100%** | **100%** | **100%** | **1** |

- ChainSight improves M5 by **66.7 points** with one fix, and by 33.3 with two.
- It adds nothing to M6, whose attack graph already finds the same links.

The program was also tested on two public Nessus exports:
[Target_Scan_b131zv.csv](https://raw.githubusercontent.com/zephinzer/comat-ceh-report/refs/heads/master/nessus/Target_Scan_b131zv.csv) and
[nessus_export.csv](https://raw.githubusercontent.com/animeshthube/nessus-vulnerability-assessment/refs/heads/main/scan-data/nessus_export.csv).

## DEMO

https://github.com/user-attachments/assets/d5722b9d-8c55-4c92-8ab5-89d9db20c6ad

## FAQ

### Why can't ChainSight build `chains.csv` by itself?

Because the information is neither in the scan, nor in the external data it uses. The scan provides 
*which* flaws are present on a machine; it does not state *which one can be exploited to target another*.

There are only two ways to find out the connections between CVEs:

1. **Derive them from the CVSS vectors** (remote entry -> local access -> escalation).
   That is exactly what M6 does already. In such case chains would have no meaning: 
   M8 would equal M6, and the evaluation would be biased in favor of M6.
2. **Use external knowledge** (documented attacks, public exploits, research).
   That is the goal of ChainSight. This database is currently not available to the script.

In other words: the script can *apply* chains, but it cannot invent them.

### Why do I see M7 = M5 and M8 = M6 when running the script on a real scan?

Without `chains.csv` there are no connections between CVEs, so ChainSight cannot improve the ranking.
The script warns you about that.

### Why do M6 and M8 sometimes simply follow the CVSS score order?

The attack graph requires an **entry** and an **escalation** on the same machine. If the machine lacks
local privilege escalation vulnerability, the attacker will never get admin rights: P(goal) = 0,
fixing any CVE makes no difference, and the ranking depends on the tie-breaker (CVSS then EPSS).
That is a real insight into that particular machine, not a bug.

### Why do all CVEs stick to the scan order in M3?

They all lack entry point.

### Why is some CVE's CVSS/EPSS score zero?

Its CVSS/EPSS score could not be found (old CVE, or temporary NVD error). Zero value is assigned 
with a warning, so the CVE goes to the bottom of rankings, instead of halting the whole process.
Running the script once again might fix a temporary problem.

### Why does it take several minutes?

CVEs missing CVSS scores are queried from the NVD, one by one. Without the API key, the NVD 
allows no more than 5 requests every 30 seconds, so ChainSight waits 6 seconds between the queries.
A CSV file with all required fields (e.g., `examples/mock.csv`) requires no Internet connection at all.

### Why is Tenable CVSS score not used?

Tenable export provides a single CVSS v2 score per *plugin*. A single plugin usually refers to several
CVEs. So ChainSight queries NIST score for each CVE instead.

### What is the evaluation?

Evaluation checks how effectively each ranking prevents the attack paths in `chains.csv`: the team
fixes the first 1, 2 or 3 CVEs, and counts the number of blocked paths. A path is blocked 
as soon as one of its CVEs is fixed. Without `chains.csv` there is nothing to evaluate: only
rankings are exported.

## Limitations

- **No chain discovery:** chains have to be provided manually in `chains.csv`. Without them M7 = M5 and M8 = M6.
- **In this proof-of-concept `chains.csv` plays two roles:** it serves as the input for M7 and M8,
  and also as the reference attack paths for the evaluation. This makes M7 and M8 favorable in the evaluation.
- **Two-level attack graph:** entry point and escalation only. Chains longer than 2 are reduced to 2 and
  CVSS v2 vectors (old CVEs) have no effect.
- **EPSS is a general probability,** not machine-specific. Also, all the CVEs are considered independent.
- **Criticality of assets has to be specified by the user,** otherwise all hosts are `medium`.
- **Input folder:** the latest CSV is used as the scan, so make sure `assets.csv` stays somewhere else.

## Future work

- Use ChainSight database to populate the chains directly.
- Split chains (for M7 and M8) and attack paths for evaluation.
- Attack graphs with more than 2 levels.
- Web interface to make it easier to generate CSV. For example you import a scan, check some checkboxes for parameters for your output, and get your output via a browser. More User-Friendly than command-line.

## Project structure

```
chainsight/
├── chainsight.py        # the whole program
├── examples/
│   ├── mock.csv         # example scan (4 CVEs, one Linux server)
│   ├── chains.csv       # example exploitation chains
│   └── assets.csv       # example asset criticality
└── results/             # generated, not versioned
```

## References

1. N. Shimizu and M. Hashimoto, "Vulnerability Management Chaining: An Integrated Framework for Efficient Cybersecurity Risk Prioritization," *IEEE Access*, vol. 14, 2026. (M4, M5)
2. S. Noel, S. Jajodia, L. Wang and A. Singhal, "Measuring Security Risk of Networks Using Attack Graphs," *International Journal of Next-Generation Computing*, vol. 1, no. 1, 2010. (M6)

Data sources: [NVD](https://nvd.nist.gov) (CVSS), [FIRST EPSS](https://www.first.org/epss/) and [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog).

---

Developed for course 8SEC201 at [Université du Québec à Chicoutimi (UQAC)](https://www.uqac.ca).

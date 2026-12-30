# Mini benchmark fixtures

This is a 28-case smoke set: two vulnerable and two safe near-miss repositories
for each of the seven CWE families in the starter Semgrep rules. It is a
development fixture set, not the required 60-repository course dataset; files
are intentionally small.

Each `cases/case_NN/` directory is an independent target repository containing
only its own source. Ground-truth labels are stored separately at
`evaluation/mini_benchmark/ground_truth.json`. When auditing a case, pass that
case directory as `repo_path`; do not scan the parent directory, which is only
a fixture collection.

The source is inert until explicitly executed. In this project, static scans
read these files; the current independent Docker PoC oracle only verifies the
narrow CWE-89 SQLite pattern. Other CWE candidates should remain unverified
until their own effect oracles are implemented.

The paired fixtures are:

| Cases | CWE | Pair design |
| --- | --- | --- |
| `case_01` / `case_02` | CWE-89 | SQL f-string / parameter binding |
| `case_03` / `case_04` | CWE-78 | shell string / validated argument vector |
| `case_05` / `case_06` | CWE-22 | user-controlled path / fixed allowlist |
| `case_07` / `case_08` | CWE-502 | pickle / JSON |
| `case_09` / `case_10` | CWE-798 | literal credential / environment variable |
| `case_11` / `case_12` | CWE-918 | user URL / fixed destination allowlist |
| `case_13` / `case_14` | CWE-79 | raw HTML marking / escaped value |
| `case_15` / `case_16` | CWE-89 | inline SQL f-string / f-string with a bound parameter |
| `case_17` / `case_18` | CWE-78 | `os.popen` shell string / `shlex.quote` before shell use |
| `case_19` / `case_20` | CWE-22 | direct `send_file` path / filename-to-fixed-file allowlist |
| `case_21` / `case_22` | CWE-502 | unsafe PyYAML loader / `safe_load` |
| `case_23` / `case_24` | CWE-798 | literal service token / explicit placeholder token |
| `case_25` / `case_26` | CWE-918 | direct `urlopen` / preconfigured destination map |
| `case_27` / `case_28` | CWE-79 | raw Flask response / escaped Flask response |

Do not treat a zero-finding result on these 28 small fixtures as evidence that
the full repository is clean or that the course metrics have been met.

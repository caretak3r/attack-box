# Daily findings — 2026-12-01 UTC

Window: 2026-12-01 00:00:00 to 2026-12-01 18:27:09 UTC (end exclusive).
Partial day. The next refresh replaces these totals.

[View in historical archive](https://silent.engineer/attack-box/findings/?day=2026-12-01) | [All findings](https://silent.engineer/attack-box/findings/)

## Public request capture

| Observation | Count |
|---|---:|
| Capture records | 5309 |
| Known operator or host | 0 |
| Local or unknown peer | 0 |
| Outside HTTP requests | 5309 |
| Distinct outside addresses | 515 |

## Outside request details

| Observation | Count |
|---|---:|
| Environment-file requests | 638 |
| Version-control probes | 197 |
| WordPress probes | 137 |
| AI discovery probes on unmatched routes | 401 |
| Model-list requests | 829 |
| Generation or chat requests | 325 |
| HTTP 2xx | 2371 |
| HTTP 4xx | 2891 |
| HTTP 5xx | 0 |
| Other HTTP status | 47 |

## Host security logs

| Observation | Count |
|---|---:|
| Retained Falco events | 0 |
| OUTPUT-DROP: | 1022 |
| CONTAINER-EGRESS-BLOCK: | 3595 |
| METADATA-BLOCK: | 0 |
| METADATA-BLOCK-OUT: | 10 |

Request categories select known routes and probes. They do not cover every request. HTTP status counts cover every outside request. Addresses are not people.

Host counts come from the retained Falco file and kernel journal. They are not linked to individual requests. Counts exclude undated Falco rows and connections that ended before HTTP. Retention and capture gaps can reduce totals. These logs do not establish exploit success.

<!-- end daily totals -->

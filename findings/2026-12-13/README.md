# Daily findings — 2026-12-13 UTC

Window: 2026-12-13 00:00:00 to 2026-12-14 00:00:00 UTC (end exclusive).

[View in historical archive](https://silent.engineer/attack-box/findings/?day=2026-12-13) | [All findings](https://silent.engineer/attack-box/findings/)

## Public request capture

| Observation | Count |
|---|---:|
| Capture records | 19466 |
| Known operator or host | 0 |
| Local or unknown peer | 0 |
| Outside HTTP requests | 19466 |
| Distinct outside addresses | 695 |

## Outside request details

| Observation | Count |
|---|---:|
| Environment-file requests | 397 |
| Version-control probes | 108 |
| WordPress probes | 43 |
| AI discovery probes on unmatched routes | 628 |
| Model-list requests | 1134 |
| Generation or chat requests | 1784 |
| HTTP 2xx | 14731 |
| HTTP 4xx | 4143 |
| HTTP 5xx | 8 |
| Other HTTP status | 584 |

## Host security logs

| Observation | Count |
|---|---:|
| Retained Falco events | 23 |
| OUTPUT-DROP: | 1275 |
| CONTAINER-EGRESS-BLOCK: | 7104 |
| METADATA-BLOCK: | 0 |
| METADATA-BLOCK-OUT: | 12 |

Request categories select known routes and probes. They do not cover every request. HTTP status counts cover every outside request. Addresses are not people.

Host counts come from the retained Falco file and kernel journal. They are not linked to individual requests. Counts exclude undated Falco rows and connections that ended before HTTP. Retention and capture gaps can reduce totals. These logs do not establish exploit success.

<!-- end daily totals -->

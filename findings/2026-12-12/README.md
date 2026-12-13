# Daily findings — 2026-12-12 UTC

Window: 2026-12-12 00:00:00 to 2026-12-13 00:00:00 UTC (end exclusive).

[View in historical archive](https://silent.engineer/attack-box/findings/?day=2026-12-12) | [All findings](https://silent.engineer/attack-box/findings/)

## Public request capture

| Observation | Count |
|---|---:|
| Capture records | 15480 |
| Known operator or host | 39 |
| Local or unknown peer | 0 |
| Outside HTTP requests | 15441 |
| Distinct outside addresses | 639 |

## Outside request details

| Observation | Count |
|---|---:|
| Environment-file requests | 184 |
| Version-control probes | 15 |
| WordPress probes | 75 |
| AI discovery probes on unmatched routes | 753 |
| Model-list requests | 1120 |
| Generation or chat requests | 1565 |
| HTTP 2xx | 10200 |
| HTTP 4xx | 4765 |
| HTTP 5xx | 19 |
| Other HTTP status | 457 |

## Host security logs

| Observation | Count |
|---|---:|
| Retained Falco events | 432 |
| OUTPUT-DROP: | 1224 |
| CONTAINER-EGRESS-BLOCK: | 5825 |
| METADATA-BLOCK: | 0 |
| METADATA-BLOCK-OUT: | 12 |

Request categories select known routes and probes. They do not cover every request. HTTP status counts cover every outside request. Addresses are not people.

Host counts come from the retained Falco file and kernel journal. They are not linked to individual requests. Counts exclude undated Falco rows and connections that ended before HTTP. Retention and capture gaps can reduce totals. These logs do not establish exploit success.

<!-- end daily totals -->

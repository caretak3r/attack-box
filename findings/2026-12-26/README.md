# Daily findings — 2026-12-26 UTC

Window: 2026-12-26 00:00:00 to 2026-12-27 00:00:00 UTC (end exclusive).

[View in historical archive](https://silent.engineer/attack-box/findings/?day=2026-12-26) | [All findings](https://silent.engineer/attack-box/findings/)

## Public request capture

| Observation | Count |
|---|---:|
| Capture records | 18691 |
| Known operator or host | 0 |
| Local or unknown peer | 0 |
| Outside HTTP requests | 18691 |
| Distinct outside addresses | 668 |

## Outside request details

| Observation | Count |
|---|---:|
| Environment-file requests | 1020 |
| Version-control probes | 133 |
| WordPress probes | 40 |
| AI discovery probes on unmatched routes | 1154 |
| Model-list requests | 1198 |
| Generation or chat requests | 713 |
| HTTP 2xx | 13227 |
| HTTP 4xx | 5009 |
| HTTP 5xx | 14 |
| Other HTTP status | 441 |

## Host security logs

| Observation | Count |
|---|---:|
| Retained Falco events | 24 |
| OUTPUT-DROP: | 1276 |
| CONTAINER-EGRESS-BLOCK: | 8441 |
| METADATA-BLOCK: | 0 |
| METADATA-BLOCK-OUT: | 20 |

Request categories select known routes and probes. They do not cover every request. HTTP status counts cover every outside request. Addresses are not people.

Host counts come from the retained Falco file and kernel journal. They are not linked to individual requests. Counts exclude undated Falco rows and connections that ended before HTTP. Retention and capture gaps can reduce totals. These logs do not establish exploit success.

<!-- end daily totals -->

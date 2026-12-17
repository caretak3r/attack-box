# Daily findings — 2026-12-16 UTC

Window: 2026-12-16 00:00:00 to 2026-12-17 00:00:00 UTC (end exclusive).

[View in historical archive](https://silent.engineer/attack-box/findings/?day=2026-12-16) | [All findings](https://silent.engineer/attack-box/findings/)

## Public request capture

| Observation | Count |
|---|---:|
| Capture records | 16415 |
| Known operator or host | 142 |
| Local or unknown peer | 0 |
| Outside HTTP requests | 16273 |
| Distinct outside addresses | 662 |

## Outside request details

| Observation | Count |
|---|---:|
| Environment-file requests | 552 |
| Version-control probes | 71 |
| WordPress probes | 218 |
| AI discovery probes on unmatched routes | 640 |
| Model-list requests | 1123 |
| Generation or chat requests | 740 |
| HTTP 2xx | 11195 |
| HTTP 4xx | 4758 |
| HTTP 5xx | 5 |
| Other HTTP status | 315 |

## Host security logs

| Observation | Count |
|---|---:|
| Retained Falco events | 172 |
| OUTPUT-DROP: | 1312 |
| CONTAINER-EGRESS-BLOCK: | 5957 |
| METADATA-BLOCK: | 0 |
| METADATA-BLOCK-OUT: | 11 |

Request categories select known routes and probes. They do not cover every request. HTTP status counts cover every outside request. Addresses are not people.

Host counts come from the retained Falco file and kernel journal. They are not linked to individual requests. Counts exclude undated Falco rows and connections that ended before HTTP. Retention and capture gaps can reduce totals. These logs do not establish exploit success.

<!-- end daily totals -->

# Daily findings — 2026-12-14 UTC

Window: 2026-12-14 00:00:00 to 2026-12-15 00:00:00 UTC (end exclusive).

[View in historical archive](https://silent.engineer/attack-box/findings/?day=2026-12-14) | [All findings](https://silent.engineer/attack-box/findings/)

## Public request capture

| Observation | Count |
|---|---:|
| Capture records | 20451 |
| Known operator or host | 0 |
| Local or unknown peer | 0 |
| Outside HTTP requests | 20451 |
| Distinct outside addresses | 824 |

## Outside request details

| Observation | Count |
|---|---:|
| Environment-file requests | 492 |
| Version-control probes | 83 |
| WordPress probes | 20 |
| AI discovery probes on unmatched routes | 993 |
| Model-list requests | 1390 |
| Generation or chat requests | 1309 |
| HTTP 2xx | 14467 |
| HTTP 4xx | 5404 |
| HTTP 5xx | 77 |
| Other HTTP status | 503 |

## Host security logs

| Observation | Count |
|---|---:|
| Retained Falco events | 24 |
| OUTPUT-DROP: | 1230 |
| CONTAINER-EGRESS-BLOCK: | 8261 |
| METADATA-BLOCK: | 0 |
| METADATA-BLOCK-OUT: | 20 |

Request categories select known routes and probes. They do not cover every request. HTTP status counts cover every outside request. Addresses are not people.

Host counts come from the retained Falco file and kernel journal. They are not linked to individual requests. Counts exclude undated Falco rows and connections that ended before HTTP. Retention and capture gaps can reduce totals. These logs do not establish exploit success.

<!-- end daily totals -->

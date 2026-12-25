# Daily findings — 2026-12-24 UTC

Window: 2026-12-24 00:00:00 to 2026-12-25 00:00:00 UTC (end exclusive).

[View in historical archive](https://silent.engineer/attack-box/findings/?day=2026-12-24) | [All findings](https://silent.engineer/attack-box/findings/)

## Public request capture

| Observation | Count |
|---|---:|
| Capture records | 24583 |
| Known operator or host | 0 |
| Local or unknown peer | 0 |
| Outside HTTP requests | 24583 |
| Distinct outside addresses | 683 |

## Outside request details

| Observation | Count |
|---|---:|
| Environment-file requests | 2807 |
| Version-control probes | 134 |
| WordPress probes | 165 |
| AI discovery probes on unmatched routes | 1654 |
| Model-list requests | 1561 |
| Generation or chat requests | 1064 |
| HTTP 2xx | 14663 |
| HTTP 4xx | 9572 |
| HTTP 5xx | 9 |
| Other HTTP status | 339 |

## Host security logs

| Observation | Count |
|---|---:|
| Retained Falco events | 24 |
| OUTPUT-DROP: | 1276 |
| CONTAINER-EGRESS-BLOCK: | 23441 |
| METADATA-BLOCK: | 0 |
| METADATA-BLOCK-OUT: | 20 |

Request categories select known routes and probes. They do not cover every request. HTTP status counts cover every outside request. Addresses are not people.

Host counts come from the retained Falco file and kernel journal. They are not linked to individual requests. Counts exclude undated Falco rows and connections that ended before HTTP. Retention and capture gaps can reduce totals. These logs do not establish exploit success.

<!-- end daily totals -->

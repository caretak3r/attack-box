# Daily findings — 2026-12-11 UTC

Window: 2026-12-11 00:00:00 to 2026-12-12 00:00:00 UTC (end exclusive).

[View in historical archive](https://silent.engineer/attack-box/findings/?day=2026-12-11) | [All findings](https://silent.engineer/attack-box/findings/)

## Public request capture

| Observation | Count |
|---|---:|
| Capture records | 13590 |
| Known operator or host | 56 |
| Local or unknown peer | 0 |
| Outside HTTP requests | 13534 |
| Distinct outside addresses | 602 |

## Outside request details

| Observation | Count |
|---|---:|
| Environment-file requests | 550 |
| Version-control probes | 48 |
| WordPress probes | 134 |
| AI discovery probes on unmatched routes | 765 |
| Model-list requests | 1080 |
| Generation or chat requests | 513 |
| HTTP 2xx | 8144 |
| HTTP 4xx | 5320 |
| HTTP 5xx | 4 |
| Other HTTP status | 66 |

## Host security logs

| Observation | Count |
|---|---:|
| Retained Falco events | 89 |
| OUTPUT-DROP: | 1437 |
| CONTAINER-EGRESS-BLOCK: | 6917 |
| METADATA-BLOCK: | 0 |
| METADATA-BLOCK-OUT: | 1 |

Request categories select known routes and probes. They do not cover every request. HTTP status counts cover every outside request. Addresses are not people.

Host counts come from the retained Falco file and kernel journal. They are not linked to individual requests. Counts exclude undated Falco rows and connections that ended before HTTP. Retention and capture gaps can reduce totals. These logs do not establish exploit success.

<!-- end daily totals -->

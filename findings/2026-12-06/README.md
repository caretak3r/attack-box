# Daily findings — 2026-12-06 UTC

Window: 2026-12-06 00:00:00 to 2026-12-07 00:00:00 UTC (end exclusive).

[View in historical archive](https://silent.engineer/attack-box/findings/?day=2026-12-06) | [All findings](https://silent.engineer/attack-box/findings/)

## Public request capture

| Observation | Count |
|---|---:|
| Capture records | 21019 |
| Known operator or host | 0 |
| Local or unknown peer | 0 |
| Outside HTTP requests | 21019 |
| Distinct outside addresses | 1027 |

## Outside request details

| Observation | Count |
|---|---:|
| Environment-file requests | 789 |
| Version-control probes | 111 |
| WordPress probes | 85 |
| AI discovery probes on unmatched routes | 1282 |
| Model-list requests | 815 |
| Generation or chat requests | 11870 |
| HTTP 2xx | 13827 |
| HTTP 4xx | 7077 |
| HTTP 5xx | 4 |
| Other HTTP status | 111 |

## Host security logs

| Observation | Count |
|---|---:|
| Retained Falco events | 0 |
| OUTPUT-DROP: | 1277 |
| CONTAINER-EGRESS-BLOCK: | 13154 |
| METADATA-BLOCK: | 0 |
| METADATA-BLOCK-OUT: | 11 |

Request categories select known routes and probes. They do not cover every request. HTTP status counts cover every outside request. Addresses are not people.

Host counts come from the retained Falco file and kernel journal. They are not linked to individual requests. Counts exclude undated Falco rows and connections that ended before HTTP. Retention and capture gaps can reduce totals. These logs do not establish exploit success.

<!-- end daily totals -->

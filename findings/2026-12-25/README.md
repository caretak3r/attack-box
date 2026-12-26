# Daily findings — 2026-12-25 UTC

Window: 2026-12-25 00:00:00 to 2026-12-26 00:00:00 UTC (end exclusive).

[View in historical archive](https://silent.engineer/attack-box/findings/?day=2026-12-25) | [All findings](https://silent.engineer/attack-box/findings/)

## Public request capture

| Observation | Count |
|---|---:|
| Capture records | 20848 |
| Known operator or host | 0 |
| Local or unknown peer | 0 |
| Outside HTTP requests | 20848 |
| Distinct outside addresses | 658 |

## Outside request details

| Observation | Count |
|---|---:|
| Environment-file requests | 1909 |
| Version-control probes | 236 |
| WordPress probes | 140 |
| AI discovery probes on unmatched routes | 1566 |
| Model-list requests | 1153 |
| Generation or chat requests | 598 |
| HTTP 2xx | 13123 |
| HTTP 4xx | 7179 |
| HTTP 5xx | 13 |
| Other HTTP status | 533 |

## Host security logs

| Observation | Count |
|---|---:|
| Retained Falco events | 59 |
| OUTPUT-DROP: | 1191 |
| CONTAINER-EGRESS-BLOCK: | 18594 |
| METADATA-BLOCK: | 0 |
| METADATA-BLOCK-OUT: | 2 |

Request categories select known routes and probes. They do not cover every request. HTTP status counts cover every outside request. Addresses are not people.

Host counts come from the retained Falco file and kernel journal. They are not linked to individual requests. Counts exclude undated Falco rows and connections that ended before HTTP. Retention and capture gaps can reduce totals. These logs do not establish exploit success.

<!-- end daily totals -->

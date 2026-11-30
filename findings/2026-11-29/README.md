# Daily findings — 2026-11-29 UTC

Window: 2026-11-29 00:00:00 to 2026-11-30 00:00:00 UTC (end exclusive).

[View in historical archive](https://silent.engineer/attack-box/findings/?day=2026-11-29) | [All findings](https://silent.engineer/attack-box/findings/)

## Public request capture

| Observation | Count |
|---|---:|
| Capture records | 7418 |
| Known operator or host | 137 |
| Local or unknown peer | 0 |
| Outside HTTP requests | 7281 |
| Distinct outside addresses | 609 |

## Outside request details

| Observation | Count |
|---|---:|
| Environment-file requests | 2158 |
| Version-control probes | 209 |
| WordPress probes | 102 |
| AI discovery probes on unmatched routes | 279 |
| Model-list requests | 135 |
| Generation or chat requests | 390 |
| HTTP 2xx | 3473 |
| HTTP 4xx | 3724 |
| HTTP 5xx | 0 |
| Other HTTP status | 84 |

## Host security logs

| Observation | Count |
|---|---:|
| Retained Falco events | 219 |
| OUTPUT-DROP: | 1216 |
| CONTAINER-EGRESS-BLOCK: | 4782 |
| METADATA-BLOCK: | 0 |
| METADATA-BLOCK-OUT: | 11 |

Request categories select known routes and probes. They do not cover every request. HTTP status counts cover every outside request. Addresses are not people.

Host counts come from the retained Falco file and kernel journal. They are not linked to individual requests. Counts exclude undated Falco rows and connections that ended before HTTP. Retention and capture gaps can reduce totals. These logs do not establish exploit success.

<!-- end daily totals -->

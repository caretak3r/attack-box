# Daily findings — 2026-12-18 UTC

Window: 2026-12-18 00:00:00 to 2026-12-19 00:00:00 UTC (end exclusive).

[View in historical archive](https://silent.engineer/attack-box/findings/?day=2026-12-18) | [All findings](https://silent.engineer/attack-box/findings/)

## Public request capture

| Observation | Count |
|---|---:|
| Capture records | 16804 |
| Known operator or host | 69 |
| Local or unknown peer | 0 |
| Outside HTTP requests | 16735 |
| Distinct outside addresses | 630 |

## Outside request details

| Observation | Count |
|---|---:|
| Environment-file requests | 437 |
| Version-control probes | 76 |
| WordPress probes | 24 |
| AI discovery probes on unmatched routes | 524 |
| Model-list requests | 1390 |
| Generation or chat requests | 587 |
| HTTP 2xx | 12934 |
| HTTP 4xx | 3327 |
| HTTP 5xx | 8 |
| Other HTTP status | 466 |

## Host security logs

| Observation | Count |
|---|---:|
| Retained Falco events | 647 |
| OUTPUT-DROP: | 1516 |
| CONTAINER-EGRESS-BLOCK: | 6985 |
| METADATA-BLOCK: | 0 |
| METADATA-BLOCK-OUT: | 12 |

Request categories select known routes and probes. They do not cover every request. HTTP status counts cover every outside request. Addresses are not people.

Host counts come from the retained Falco file and kernel journal. They are not linked to individual requests. Counts exclude undated Falco rows and connections that ended before HTTP. Retention and capture gaps can reduce totals. These logs do not establish exploit success.

<!-- end daily totals -->

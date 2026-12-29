# Daily findings — 2026-12-28 UTC

Window: 2026-12-28 00:00:00 to 2026-12-29 00:00:00 UTC (end exclusive).

[View in historical archive](https://silent.engineer/attack-box/findings/?day=2026-12-28) | [All findings](https://silent.engineer/attack-box/findings/)

## Public request capture

| Observation | Count |
|---|---:|
| Capture records | 18487 |
| Known operator or host | 0 |
| Local or unknown peer | 0 |
| Outside HTTP requests | 18487 |
| Distinct outside addresses | 759 |

## Outside request details

| Observation | Count |
|---|---:|
| Environment-file requests | 998 |
| Version-control probes | 97 |
| WordPress probes | 119 |
| AI discovery probes on unmatched routes | 734 |
| Model-list requests | 1333 |
| Generation or chat requests | 537 |
| HTTP 2xx | 12071 |
| HTTP 4xx | 6030 |
| HTTP 5xx | 7 |
| Other HTTP status | 379 |

## Host security logs

| Observation | Count |
|---|---:|
| Retained Falco events | 24 |
| OUTPUT-DROP: | 1188 |
| CONTAINER-EGRESS-BLOCK: | 12827 |
| METADATA-BLOCK: | 0 |
| METADATA-BLOCK-OUT: | 11 |

Request categories select known routes and probes. They do not cover every request. HTTP status counts cover every outside request. Addresses are not people.

Host counts come from the retained Falco file and kernel journal. They are not linked to individual requests. Counts exclude undated Falco rows and connections that ended before HTTP. Retention and capture gaps can reduce totals. These logs do not establish exploit success.

<!-- end daily totals -->

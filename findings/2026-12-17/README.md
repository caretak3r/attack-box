# Daily findings — 2026-12-17 UTC

Window: 2026-12-17 00:00:00 to 2026-12-18 00:00:00 UTC (end exclusive).

[View in historical archive](https://silent.engineer/attack-box/findings/?day=2026-12-17) | [All findings](https://silent.engineer/attack-box/findings/)

## Public request capture

| Observation | Count |
|---|---:|
| Capture records | 24182 |
| Known operator or host | 0 |
| Local or unknown peer | 0 |
| Outside HTTP requests | 24182 |
| Distinct outside addresses | 572 |

## Outside request details

| Observation | Count |
|---|---:|
| Environment-file requests | 383 |
| Version-control probes | 53 |
| WordPress probes | 59 |
| AI discovery probes on unmatched routes | 840 |
| Model-list requests | 1270 |
| Generation or chat requests | 363 |
| HTTP 2xx | 11515 |
| HTTP 4xx | 12600 |
| HTTP 5xx | 4 |
| Other HTTP status | 63 |

## Host security logs

| Observation | Count |
|---|---:|
| Retained Falco events | 25 |
| OUTPUT-DROP: | 1234 |
| CONTAINER-EGRESS-BLOCK: | 24244 |
| METADATA-BLOCK: | 0 |
| METADATA-BLOCK-OUT: | 12 |

Request categories select known routes and probes. They do not cover every request. HTTP status counts cover every outside request. Addresses are not people.

Host counts come from the retained Falco file and kernel journal. They are not linked to individual requests. Counts exclude undated Falco rows and connections that ended before HTTP. Retention and capture gaps can reduce totals. These logs do not establish exploit success.

<!-- end daily totals -->

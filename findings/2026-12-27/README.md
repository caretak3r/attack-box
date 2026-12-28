# Daily findings — 2026-12-27 UTC

Window: 2026-12-27 00:00:00 to 2026-12-28 00:00:00 UTC (end exclusive).

[View in historical archive](https://silent.engineer/attack-box/findings/?day=2026-12-27) | [All findings](https://silent.engineer/attack-box/findings/)

## Public request capture

| Observation | Count |
|---|---:|
| Capture records | 56702 |
| Known operator or host | 0 |
| Local or unknown peer | 0 |
| Outside HTTP requests | 56702 |
| Distinct outside addresses | 761 |

## Outside request details

| Observation | Count |
|---|---:|
| Environment-file requests | 3012 |
| Version-control probes | 288 |
| WordPress probes | 63 |
| AI discovery probes on unmatched routes | 1088 |
| Model-list requests | 1083 |
| Generation or chat requests | 529 |
| HTTP 2xx | 13392 |
| HTTP 4xx | 43225 |
| HTTP 5xx | 10 |
| Other HTTP status | 75 |

## Host security logs

| Observation | Count |
|---|---:|
| Retained Falco events | 24 |
| OUTPUT-DROP: | 1221 |
| CONTAINER-EGRESS-BLOCK: | 20115 |
| METADATA-BLOCK: | 0 |
| METADATA-BLOCK-OUT: | 11 |

Request categories select known routes and probes. They do not cover every request. HTTP status counts cover every outside request. Addresses are not people.

Host counts come from the retained Falco file and kernel journal. They are not linked to individual requests. Counts exclude undated Falco rows and connections that ended before HTTP. Retention and capture gaps can reduce totals. These logs do not establish exploit success.

<!-- end daily totals -->

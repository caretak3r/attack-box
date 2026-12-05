# Daily findings — 2026-12-04 UTC

Window: 2026-12-04 00:00:00 to 2026-12-05 00:00:00 UTC (end exclusive).

[View in historical archive](https://silent.engineer/attack-box/findings/?day=2026-12-04) | [All findings](https://silent.engineer/attack-box/findings/)

## Public request capture

| Observation | Count |
|---|---:|
| Capture records | 6172 |
| Known operator or host | 0 |
| Local or unknown peer | 0 |
| Outside HTTP requests | 6172 |
| Distinct outside addresses | 635 |

## Outside request details

| Observation | Count |
|---|---:|
| Environment-file requests | 384 |
| Version-control probes | 42 |
| WordPress probes | 128 |
| AI discovery probes on unmatched routes | 209 |
| Model-list requests | 510 |
| Generation or chat requests | 405 |
| HTTP 2xx | 2850 |
| HTTP 4xx | 2763 |
| HTTP 5xx | 10 |
| Other HTTP status | 549 |

## Host security logs

| Observation | Count |
|---|---:|
| Retained Falco events | 0 |
| OUTPUT-DROP: | 1283 |
| CONTAINER-EGRESS-BLOCK: | 6302 |
| METADATA-BLOCK: | 0 |
| METADATA-BLOCK-OUT: | 20 |

Request categories select known routes and probes. They do not cover every request. HTTP status counts cover every outside request. Addresses are not people.

Host counts come from the retained Falco file and kernel journal. They are not linked to individual requests. Counts exclude undated Falco rows and connections that ended before HTTP. Retention and capture gaps can reduce totals. These logs do not establish exploit success.

<!-- end daily totals -->

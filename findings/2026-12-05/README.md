# Daily findings — 2026-12-05 UTC

Window: 2026-12-05 00:00:00 to 2026-12-06 00:00:00 UTC (end exclusive).

[View in historical archive](https://silent.engineer/attack-box/findings/?day=2026-12-05) | [All findings](https://silent.engineer/attack-box/findings/)

## Public request capture

| Observation | Count |
|---|---:|
| Capture records | 13487 |
| Known operator or host | 0 |
| Local or unknown peer | 0 |
| Outside HTTP requests | 13487 |
| Distinct outside addresses | 485 |

## Outside request details

| Observation | Count |
|---|---:|
| Environment-file requests | 238 |
| Version-control probes | 62 |
| WordPress probes | 18 |
| AI discovery probes on unmatched routes | 614 |
| Model-list requests | 758 |
| Generation or chat requests | 6603 |
| HTTP 2xx | 8172 |
| HTTP 4xx | 4651 |
| HTTP 5xx | 28 |
| Other HTTP status | 636 |

## Host security logs

| Observation | Count |
|---|---:|
| Retained Falco events | 0 |
| OUTPUT-DROP: | 1221 |
| CONTAINER-EGRESS-BLOCK: | 10916 |
| METADATA-BLOCK: | 0 |
| METADATA-BLOCK-OUT: | 11 |

Request categories select known routes and probes. They do not cover every request. HTTP status counts cover every outside request. Addresses are not people.

Host counts come from the retained Falco file and kernel journal. They are not linked to individual requests. Counts exclude undated Falco rows and connections that ended before HTTP. Retention and capture gaps can reduce totals. These logs do not establish exploit success.

<!-- end daily totals -->

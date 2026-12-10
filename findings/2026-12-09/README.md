# Daily findings — 2026-12-09 UTC

Window: 2026-12-09 00:00:00 to 2026-12-10 00:00:00 UTC (end exclusive).

[View in historical archive](https://silent.engineer/attack-box/findings/?day=2026-12-09) | [All findings](https://silent.engineer/attack-box/findings/)

## Public request capture

| Observation | Count |
|---|---:|
| Capture records | 36435 |
| Known operator or host | 0 |
| Local or unknown peer | 0 |
| Outside HTTP requests | 36435 |
| Distinct outside addresses | 622 |

## Outside request details

| Observation | Count |
|---|---:|
| Environment-file requests | 533 |
| Version-control probes | 84 |
| WordPress probes | 77 |
| AI discovery probes on unmatched routes | 1324 |
| Model-list requests | 1060 |
| Generation or chat requests | 24664 |
| HTTP 2xx | 26420 |
| HTTP 4xx | 9390 |
| HTTP 5xx | 15 |
| Other HTTP status | 610 |

## Host security logs

| Observation | Count |
|---|---:|
| Retained Falco events | 34 |
| OUTPUT-DROP: | 1307 |
| CONTAINER-EGRESS-BLOCK: | 14995 |
| METADATA-BLOCK: | 0 |
| METADATA-BLOCK-OUT: | 11 |

Request categories select known routes and probes. They do not cover every request. HTTP status counts cover every outside request. Addresses are not people.

Host counts come from the retained Falco file and kernel journal. They are not linked to individual requests. Counts exclude undated Falco rows and connections that ended before HTTP. Retention and capture gaps can reduce totals. These logs do not establish exploit success.

<!-- end daily totals -->

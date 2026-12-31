# Daily findings — 2026-12-30 UTC

Window: 2026-12-30 00:00:00 to 2026-12-31 00:00:00 UTC (end exclusive).

[View in historical archive](https://silent.engineer/attack-box/findings/?day=2026-12-30) | [All findings](https://silent.engineer/attack-box/findings/)

## Public request capture

| Observation | Count |
|---|---:|
| Capture records | 18591 |
| Known operator or host | 0 |
| Local or unknown peer | 0 |
| Outside HTTP requests | 18591 |
| Distinct outside addresses | 901 |

## Outside request details

| Observation | Count |
|---|---:|
| Environment-file requests | 602 |
| Version-control probes | 84 |
| WordPress probes | 40 |
| AI discovery probes on unmatched routes | 783 |
| Model-list requests | 1178 |
| Generation or chat requests | 1070 |
| HTTP 2xx | 13081 |
| HTTP 4xx | 5165 |
| HTTP 5xx | 3 |
| Other HTTP status | 342 |

## Host security logs

| Observation | Count |
|---|---:|
| Retained Falco events | 23 |
| OUTPUT-DROP: | 1232 |
| CONTAINER-EGRESS-BLOCK: | 7219 |
| METADATA-BLOCK: | 0 |
| METADATA-BLOCK-OUT: | 12 |

Request categories select known routes and probes. They do not cover every request. HTTP status counts cover every outside request. Addresses are not people.

Host counts come from the retained Falco file and kernel journal. They are not linked to individual requests. Counts exclude undated Falco rows and connections that ended before HTTP. Retention and capture gaps can reduce totals. These logs do not establish exploit success.

<!-- end daily totals -->

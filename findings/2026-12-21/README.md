# Daily findings — 2026-12-21 UTC

Window: 2026-12-21 00:00:00 to 2026-12-22 00:00:00 UTC (end exclusive).

[View in historical archive](https://silent.engineer/attack-box/findings/?day=2026-12-21) | [All findings](https://silent.engineer/attack-box/findings/)

## Public request capture

| Observation | Count |
|---|---:|
| Capture records | 13732 |
| Known operator or host | 0 |
| Local or unknown peer | 0 |
| Outside HTTP requests | 13732 |
| Distinct outside addresses | 620 |

## Outside request details

| Observation | Count |
|---|---:|
| Environment-file requests | 1273 |
| Version-control probes | 110 |
| WordPress probes | 42 |
| AI discovery probes on unmatched routes | 892 |
| Model-list requests | 1268 |
| Generation or chat requests | 725 |
| HTTP 2xx | 8204 |
| HTTP 4xx | 5236 |
| HTTP 5xx | 4 |
| Other HTTP status | 288 |

## Host security logs

| Observation | Count |
|---|---:|
| Retained Falco events | 24 |
| OUTPUT-DROP: | 1274 |
| CONTAINER-EGRESS-BLOCK: | 7028 |
| METADATA-BLOCK: | 0 |
| METADATA-BLOCK-OUT: | 11 |

Request categories select known routes and probes. They do not cover every request. HTTP status counts cover every outside request. Addresses are not people.

Host counts come from the retained Falco file and kernel journal. They are not linked to individual requests. Counts exclude undated Falco rows and connections that ended before HTTP. Retention and capture gaps can reduce totals. These logs do not establish exploit success.

<!-- end daily totals -->

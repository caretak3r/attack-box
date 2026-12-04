# Daily findings — 2026-12-03 UTC

Window: 2026-12-03 00:00:00 to 2026-12-04 00:00:00 UTC (end exclusive).

[View in historical archive](https://silent.engineer/attack-box/findings/?day=2026-12-03) | [All findings](https://silent.engineer/attack-box/findings/)

## Public request capture

| Observation | Count |
|---|---:|
| Capture records | 145083 |
| Known operator or host | 0 |
| Local or unknown peer | 0 |
| Outside HTTP requests | 145083 |
| Distinct outside addresses | 520 |

## Outside request details

| Observation | Count |
|---|---:|
| Environment-file requests | 367 |
| Version-control probes | 155 |
| WordPress probes | 163 |
| AI discovery probes on unmatched routes | 665 |
| Model-list requests | 87505 |
| Generation or chat requests | 51343 |
| HTTP 2xx | 140582 |
| HTTP 4xx | 4447 |
| HTTP 5xx | 6 |
| Other HTTP status | 48 |

## Host security logs

| Observation | Count |
|---|---:|
| Retained Falco events | 0 |
| OUTPUT-DROP: | 1289 |
| CONTAINER-EGRESS-BLOCK: | 4732 |
| METADATA-BLOCK: | 0 |
| METADATA-BLOCK-OUT: | 2 |

Request categories select known routes and probes. They do not cover every request. HTTP status counts cover every outside request. Addresses are not people.

Host counts come from the retained Falco file and kernel journal. They are not linked to individual requests. Counts exclude undated Falco rows and connections that ended before HTTP. Retention and capture gaps can reduce totals. These logs do not establish exploit success.

<!-- end daily totals -->

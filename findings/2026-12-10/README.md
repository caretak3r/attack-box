# Daily findings — 2026-12-10 UTC

Window: 2026-12-10 00:00:00 to 2026-12-11 00:00:00 UTC (end exclusive).

[View in historical archive](https://silent.engineer/attack-box/findings/?day=2026-12-10) | [All findings](https://silent.engineer/attack-box/findings/)

## Public request capture

| Observation | Count |
|---|---:|
| Capture records | 27602 |
| Known operator or host | 169 |
| Local or unknown peer | 0 |
| Outside HTTP requests | 27433 |
| Distinct outside addresses | 679 |

## Outside request details

| Observation | Count |
|---|---:|
| Environment-file requests | 6988 |
| Version-control probes | 170 |
| WordPress probes | 171 |
| AI discovery probes on unmatched routes | 1350 |
| Model-list requests | 1079 |
| Generation or chat requests | 3281 |
| HTTP 2xx | 17205 |
| HTTP 4xx | 10058 |
| HTTP 5xx | 14 |
| Other HTTP status | 156 |

## Host security logs

| Observation | Count |
|---|---:|
| Retained Falco events | 219 |
| OUTPUT-DROP: | 1215 |
| CONTAINER-EGRESS-BLOCK: | 8388 |
| METADATA-BLOCK: | 0 |
| METADATA-BLOCK-OUT: | 20 |

Request categories select known routes and probes. They do not cover every request. HTTP status counts cover every outside request. Addresses are not people.

Host counts come from the retained Falco file and kernel journal. They are not linked to individual requests. Counts exclude undated Falco rows and connections that ended before HTTP. Retention and capture gaps can reduce totals. These logs do not establish exploit success.

<!-- end daily totals -->

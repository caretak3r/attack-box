# Daily findings — 2026-12-15 UTC

Window: 2026-12-15 00:00:00 to 2026-12-16 00:00:00 UTC (end exclusive).

[View in historical archive](https://silent.engineer/attack-box/findings/?day=2026-12-15) | [All findings](https://silent.engineer/attack-box/findings/)

## Public request capture

| Observation | Count |
|---|---:|
| Capture records | 20391 |
| Known operator or host | 0 |
| Local or unknown peer | 0 |
| Outside HTTP requests | 20391 |
| Distinct outside addresses | 735 |

## Outside request details

| Observation | Count |
|---|---:|
| Environment-file requests | 2158 |
| Version-control probes | 95 |
| WordPress probes | 319 |
| AI discovery probes on unmatched routes | 722 |
| Model-list requests | 1046 |
| Generation or chat requests | 815 |
| HTTP 2xx | 10317 |
| HTTP 4xx | 9379 |
| HTTP 5xx | 15 |
| Other HTTP status | 680 |

## Host security logs

| Observation | Count |
|---|---:|
| Retained Falco events | 24 |
| OUTPUT-DROP: | 1232 |
| CONTAINER-EGRESS-BLOCK: | 11407 |
| METADATA-BLOCK: | 0 |
| METADATA-BLOCK-OUT: | 11 |

Request categories select known routes and probes. They do not cover every request. HTTP status counts cover every outside request. Addresses are not people.

Host counts come from the retained Falco file and kernel journal. They are not linked to individual requests. Counts exclude undated Falco rows and connections that ended before HTTP. Retention and capture gaps can reduce totals. These logs do not establish exploit success.

<!-- end daily totals -->

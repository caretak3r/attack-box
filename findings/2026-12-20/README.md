# Daily findings — 2026-12-20 UTC

Window: 2026-12-20 00:00:00 to 2026-12-21 00:00:00 UTC (end exclusive).

[View in historical archive](https://silent.engineer/attack-box/findings/?day=2026-12-20) | [All findings](https://silent.engineer/attack-box/findings/)

## Public request capture

| Observation | Count |
|---|---:|
| Capture records | 10251 |
| Known operator or host | 0 |
| Local or unknown peer | 0 |
| Outside HTTP requests | 10251 |
| Distinct outside addresses | 604 |

## Outside request details

| Observation | Count |
|---|---:|
| Environment-file requests | 1020 |
| Version-control probes | 100 |
| WordPress probes | 88 |
| AI discovery probes on unmatched routes | 706 |
| Model-list requests | 1087 |
| Generation or chat requests | 914 |
| HTTP 2xx | 5179 |
| HTTP 4xx | 4330 |
| HTTP 5xx | 3 |
| Other HTTP status | 739 |

## Host security logs

| Observation | Count |
|---|---:|
| Retained Falco events | 24 |
| OUTPUT-DROP: | 1278 |
| CONTAINER-EGRESS-BLOCK: | 8189 |
| METADATA-BLOCK: | 0 |
| METADATA-BLOCK-OUT: | 11 |

Request categories select known routes and probes. They do not cover every request. HTTP status counts cover every outside request. Addresses are not people.

Host counts come from the retained Falco file and kernel journal. They are not linked to individual requests. Counts exclude undated Falco rows and connections that ended before HTTP. Retention and capture gaps can reduce totals. These logs do not establish exploit success.

<!-- end daily totals -->

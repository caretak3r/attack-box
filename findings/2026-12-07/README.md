# Daily findings — 2026-12-07 UTC

Window: 2026-12-07 00:00:00 to 2026-12-08 00:00:00 UTC (end exclusive).

[View in historical archive](https://silent.engineer/attack-box/findings/?day=2026-12-07) | [All findings](https://silent.engineer/attack-box/findings/)

## Public request capture

| Observation | Count |
|---|---:|
| Capture records | 19499 |
| Known operator or host | 0 |
| Local or unknown peer | 0 |
| Outside HTTP requests | 19499 |
| Distinct outside addresses | 597 |

## Outside request details

| Observation | Count |
|---|---:|
| Environment-file requests | 852 |
| Version-control probes | 99 |
| WordPress probes | 70 |
| AI discovery probes on unmatched routes | 1044 |
| Model-list requests | 1034 |
| Generation or chat requests | 8785 |
| HTTP 2xx | 12333 |
| HTTP 4xx | 6606 |
| HTTP 5xx | 4 |
| Other HTTP status | 556 |

## Host security logs

| Observation | Count |
|---|---:|
| Retained Falco events | 0 |
| OUTPUT-DROP: | 1231 |
| CONTAINER-EGRESS-BLOCK: | 13753 |
| METADATA-BLOCK: | 0 |
| METADATA-BLOCK-OUT: | 12 |

Request categories select known routes and probes. They do not cover every request. HTTP status counts cover every outside request. Addresses are not people.

Host counts come from the retained Falco file and kernel journal. They are not linked to individual requests. Counts exclude undated Falco rows and connections that ended before HTTP. Retention and capture gaps can reduce totals. These logs do not establish exploit success.

<!-- end daily totals -->

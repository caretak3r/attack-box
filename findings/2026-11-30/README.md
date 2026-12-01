# Daily findings — 2026-11-30 UTC

Window: 2026-11-30 00:00:00 to 2026-12-01 00:00:00 UTC (end exclusive).

[View in historical archive](https://silent.engineer/attack-box/findings/?day=2026-11-30) | [All findings](https://silent.engineer/attack-box/findings/)

## Public request capture

| Observation | Count |
|---|---:|
| Capture records | 8541 |
| Known operator or host | 0 |
| Local or unknown peer | 0 |
| Outside HTTP requests | 8541 |
| Distinct outside addresses | 525 |

## Outside request details

| Observation | Count |
|---|---:|
| Environment-file requests | 1792 |
| Version-control probes | 188 |
| WordPress probes | 183 |
| AI discovery probes on unmatched routes | 508 |
| Model-list requests | 346 |
| Generation or chat requests | 393 |
| HTTP 2xx | 3400 |
| HTTP 4xx | 5039 |
| HTTP 5xx | 0 |
| Other HTTP status | 102 |

## Host security logs

| Observation | Count |
|---|---:|
| Retained Falco events | 0 |
| OUTPUT-DROP: | 1299 |
| CONTAINER-EGRESS-BLOCK: | 2958 |
| METADATA-BLOCK: | 0 |
| METADATA-BLOCK-OUT: | 12 |

Request categories select known routes and probes. They do not cover every request. HTTP status counts cover every outside request. Addresses are not people.

Host counts come from the retained Falco file and kernel journal. They are not linked to individual requests. Counts exclude undated Falco rows and connections that ended before HTTP. Retention and capture gaps can reduce totals. These logs do not establish exploit success.

<!-- end daily totals -->

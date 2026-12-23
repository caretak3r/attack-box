# Daily findings — 2026-12-22 UTC

Window: 2026-12-22 00:00:00 to 2026-12-23 00:00:00 UTC (end exclusive).

[View in historical archive](https://silent.engineer/attack-box/findings/?day=2026-12-22) | [All findings](https://silent.engineer/attack-box/findings/)

## Public request capture

| Observation | Count |
|---|---:|
| Capture records | 20285 |
| Known operator or host | 0 |
| Local or unknown peer | 0 |
| Outside HTTP requests | 20285 |
| Distinct outside addresses | 581 |

## Outside request details

| Observation | Count |
|---|---:|
| Environment-file requests | 1255 |
| Version-control probes | 108 |
| WordPress probes | 64 |
| AI discovery probes on unmatched routes | 1812 |
| Model-list requests | 1371 |
| Generation or chat requests | 938 |
| HTTP 2xx | 12611 |
| HTTP 4xx | 7175 |
| HTTP 5xx | 5 |
| Other HTTP status | 494 |

## Host security logs

| Observation | Count |
|---|---:|
| Retained Falco events | 23 |
| OUTPUT-DROP: | 1166 |
| CONTAINER-EGRESS-BLOCK: | 11522 |
| METADATA-BLOCK: | 0 |
| METADATA-BLOCK-OUT: | 12 |

Request categories select known routes and probes. They do not cover every request. HTTP status counts cover every outside request. Addresses are not people.

Host counts come from the retained Falco file and kernel journal. They are not linked to individual requests. Counts exclude undated Falco rows and connections that ended before HTTP. Retention and capture gaps can reduce totals. These logs do not establish exploit success.

<!-- end daily totals -->

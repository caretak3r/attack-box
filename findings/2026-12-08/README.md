# Daily findings — 2026-12-08 UTC

Window: 2026-12-08 00:00:00 to 2026-12-09 00:00:00 UTC (end exclusive).

[View in historical archive](https://silent.engineer/attack-box/findings/?day=2026-12-08) | [All findings](https://silent.engineer/attack-box/findings/)

## Public request capture

| Observation | Count |
|---|---:|
| Capture records | 20263 |
| Known operator or host | 0 |
| Local or unknown peer | 0 |
| Outside HTTP requests | 20263 |
| Distinct outside addresses | 615 |

## Outside request details

| Observation | Count |
|---|---:|
| Environment-file requests | 922 |
| Version-control probes | 71 |
| WordPress probes | 147 |
| AI discovery probes on unmatched routes | 916 |
| Model-list requests | 928 |
| Generation or chat requests | 8595 |
| HTTP 2xx | 11578 |
| HTTP 4xx | 7995 |
| HTTP 5xx | 16 |
| Other HTTP status | 674 |

## Host security logs

| Observation | Count |
|---|---:|
| Retained Falco events | 1 |
| OUTPUT-DROP: | 1169 |
| CONTAINER-EGRESS-BLOCK: | 11563 |
| METADATA-BLOCK: | 0 |
| METADATA-BLOCK-OUT: | 12 |

Request categories select known routes and probes. They do not cover every request. HTTP status counts cover every outside request. Addresses are not people.

Host counts come from the retained Falco file and kernel journal. They are not linked to individual requests. Counts exclude undated Falco rows and connections that ended before HTTP. Retention and capture gaps can reduce totals. These logs do not establish exploit success.

<!-- end daily totals -->

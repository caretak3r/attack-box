# Daily findings — 2026-12-19 UTC

Window: 2026-12-19 00:00:00 to 2026-12-20 00:00:00 UTC (end exclusive).

[View in historical archive](https://silent.engineer/attack-box/findings/?day=2026-12-19) | [All findings](https://silent.engineer/attack-box/findings/)

## Public request capture

| Observation | Count |
|---|---:|
| Capture records | 16010 |
| Known operator or host | 0 |
| Local or unknown peer | 0 |
| Outside HTTP requests | 16010 |
| Distinct outside addresses | 684 |

## Outside request details

| Observation | Count |
|---|---:|
| Environment-file requests | 637 |
| Version-control probes | 69 |
| WordPress probes | 87 |
| AI discovery probes on unmatched routes | 614 |
| Model-list requests | 1272 |
| Generation or chat requests | 1000 |
| HTTP 2xx | 10667 |
| HTTP 4xx | 4612 |
| HTTP 5xx | 7 |
| Other HTTP status | 724 |

## Host security logs

| Observation | Count |
|---|---:|
| Retained Falco events | 24 |
| OUTPUT-DROP: | 1229 |
| CONTAINER-EGRESS-BLOCK: | 11248 |
| METADATA-BLOCK: | 0 |
| METADATA-BLOCK-OUT: | 20 |

Request categories select known routes and probes. They do not cover every request. HTTP status counts cover every outside request. Addresses are not people.

Host counts come from the retained Falco file and kernel journal. They are not linked to individual requests. Counts exclude undated Falco rows and connections that ended before HTTP. Retention and capture gaps can reduce totals. These logs do not establish exploit success.

<!-- end daily totals -->

# Daily findings — 2026-12-31 UTC

Window: 2026-12-31 00:00:00 to 2027-01-01 00:00:00 UTC (end exclusive).

[View in historical archive](https://silent.engineer/attack-box/findings/?day=2026-12-31) | [All findings](https://silent.engineer/attack-box/findings/)

## Public request capture

| Observation | Count |
|---|---:|
| Capture records | 23460 |
| Known operator or host | 0 |
| Local or unknown peer | 0 |
| Outside HTTP requests | 23460 |
| Distinct outside addresses | 1853 |

## Outside request details

| Observation | Count |
|---|---:|
| Environment-file requests | 541 |
| Version-control probes | 106 |
| WordPress probes | 66 |
| AI discovery probes on unmatched routes | 1669 |
| Model-list requests | 2275 |
| Generation or chat requests | 2170 |
| HTTP 2xx | 16704 |
| HTTP 4xx | 6382 |
| HTTP 5xx | 1 |
| Other HTTP status | 373 |

## Host security logs

| Observation | Count |
|---|---:|
| Retained Falco events | 24 |
| OUTPUT-DROP: | 1203 |
| CONTAINER-EGRESS-BLOCK: | 17604 |
| METADATA-BLOCK: | 0 |
| METADATA-BLOCK-OUT: | 20 |

Request categories select known routes and probes. They do not cover every request. HTTP status counts cover every outside request. Addresses are not people.

Host counts come from the retained Falco file and kernel journal. They are not linked to individual requests. Counts exclude undated Falco rows and connections that ended before HTTP. Retention and capture gaps can reduce totals. These logs do not establish exploit success.

<!-- end daily totals -->

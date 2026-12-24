# Daily findings — 2026-12-23 UTC

Window: 2026-12-23 00:00:00 to 2026-12-24 00:00:00 UTC (end exclusive).

[View in historical archive](https://silent.engineer/attack-box/findings/?day=2026-12-23) | [All findings](https://silent.engineer/attack-box/findings/)

## Public request capture

| Observation | Count |
|---|---:|
| Capture records | 17860 |
| Known operator or host | 0 |
| Local or unknown peer | 0 |
| Outside HTTP requests | 17860 |
| Distinct outside addresses | 604 |

## Outside request details

| Observation | Count |
|---|---:|
| Environment-file requests | 1235 |
| Version-control probes | 56 |
| WordPress probes | 62 |
| AI discovery probes on unmatched routes | 1133 |
| Model-list requests | 1182 |
| Generation or chat requests | 1073 |
| HTTP 2xx | 12420 |
| HTTP 4xx | 4893 |
| HTTP 5xx | 12 |
| Other HTTP status | 535 |

## Host security logs

| Observation | Count |
|---|---:|
| Retained Falco events | 24 |
| OUTPUT-DROP: | 1275 |
| CONTAINER-EGRESS-BLOCK: | 9757 |
| METADATA-BLOCK: | 0 |
| METADATA-BLOCK-OUT: | 12 |

Request categories select known routes and probes. They do not cover every request. HTTP status counts cover every outside request. Addresses are not people.

Host counts come from the retained Falco file and kernel journal. They are not linked to individual requests. Counts exclude undated Falco rows and connections that ended before HTTP. Retention and capture gaps can reduce totals. These logs do not establish exploit success.

<!-- end daily totals -->

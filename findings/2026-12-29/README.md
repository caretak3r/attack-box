# Daily findings — 2026-12-29 UTC

Window: 2026-12-29 00:00:00 to 2026-12-30 00:00:00 UTC (end exclusive).

[View in historical archive](https://silent.engineer/attack-box/findings/?day=2026-12-29) | [All findings](https://silent.engineer/attack-box/findings/)

## Public request capture

| Observation | Count |
|---|---:|
| Capture records | 20171 |
| Known operator or host | 0 |
| Local or unknown peer | 0 |
| Outside HTTP requests | 20171 |
| Distinct outside addresses | 824 |

## Outside request details

| Observation | Count |
|---|---:|
| Environment-file requests | 1156 |
| Version-control probes | 179 |
| WordPress probes | 61 |
| AI discovery probes on unmatched routes | 875 |
| Model-list requests | 943 |
| Generation or chat requests | 1272 |
| HTTP 2xx | 12531 |
| HTTP 4xx | 7054 |
| HTTP 5xx | 12 |
| Other HTTP status | 574 |

## Host security logs

| Observation | Count |
|---|---:|
| Retained Falco events | 24 |
| OUTPUT-DROP: | 1300 |
| CONTAINER-EGRESS-BLOCK: | 16701 |
| METADATA-BLOCK: | 0 |
| METADATA-BLOCK-OUT: | 12 |

Request categories select known routes and probes. They do not cover every request. HTTP status counts cover every outside request. Addresses are not people.

Host counts come from the retained Falco file and kernel journal. They are not linked to individual requests. Counts exclude undated Falco rows and connections that ended before HTTP. Retention and capture gaps can reduce totals. These logs do not establish exploit success.

<!-- end daily totals -->

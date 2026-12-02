# Daily findings — 2026-12-01 UTC

Window: 2026-12-01 00:00:00 to 2026-12-02 00:00:00 UTC (end exclusive).

[View in historical archive](https://silent.engineer/attack-box/findings/?day=2026-12-01) | [All findings](https://silent.engineer/attack-box/findings/)

## Public request capture

| Observation | Count |
|---|---:|
| Capture records | 6095 |
| Known operator or host | 0 |
| Local or unknown peer | 0 |
| Outside HTTP requests | 6095 |
| Distinct outside addresses | 595 |

## Outside request details

| Observation | Count |
|---|---:|
| Environment-file requests | 679 |
| Version-control probes | 199 |
| WordPress probes | 137 |
| AI discovery probes on unmatched routes | 457 |
| Model-list requests | 897 |
| Generation or chat requests | 375 |
| HTTP 2xx | 2709 |
| HTTP 4xx | 3335 |
| HTTP 5xx | 0 |
| Other HTTP status | 51 |

## Host security logs

| Observation | Count |
|---|---:|
| Retained Falco events | 0 |
| OUTPUT-DROP: | 1204 |
| CONTAINER-EGRESS-BLOCK: | 4360 |
| METADATA-BLOCK: | 0 |
| METADATA-BLOCK-OUT: | 12 |

Request categories select known routes and probes. They do not cover every request. HTTP status counts cover every outside request. Addresses are not people.

Host counts come from the retained Falco file and kernel journal. They are not linked to individual requests. Counts exclude undated Falco rows and connections that ended before HTTP. Retention and capture gaps can reduce totals. These logs do not establish exploit success.

<!-- end daily totals -->

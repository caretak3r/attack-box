# Daily findings — 2026-12-02 UTC

Window: 2026-12-02 00:00:00 to 2026-12-03 00:00:00 UTC (end exclusive).

[View in historical archive](https://silent.engineer/attack-box/findings/?day=2026-12-02) | [All findings](https://silent.engineer/attack-box/findings/)

## Public request capture

| Observation | Count |
|---|---:|
| Capture records | 5883 |
| Known operator or host | 78 |
| Local or unknown peer | 0 |
| Outside HTTP requests | 5805 |
| Distinct outside addresses | 570 |

## Outside request details

| Observation | Count |
|---|---:|
| Environment-file requests | 546 |
| Version-control probes | 47 |
| WordPress probes | 179 |
| AI discovery probes on unmatched routes | 404 |
| Model-list requests | 149 |
| Generation or chat requests | 550 |
| HTTP 2xx | 2195 |
| HTTP 4xx | 3547 |
| HTTP 5xx | 5 |
| Other HTTP status | 58 |

## Host security logs

| Observation | Count |
|---|---:|
| Retained Falco events | 73 |
| OUTPUT-DROP: | 1249 |
| CONTAINER-EGRESS-BLOCK: | 3717 |
| METADATA-BLOCK: | 0 |
| METADATA-BLOCK-OUT: | 20 |

Request categories select known routes and probes. They do not cover every request. HTTP status counts cover every outside request. Addresses are not people.

Host counts come from the retained Falco file and kernel journal. They are not linked to individual requests. Counts exclude undated Falco rows and connections that ended before HTTP. Retention and capture gaps can reduce totals. These logs do not establish exploit success.

<!-- end daily totals -->

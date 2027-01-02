# Daily findings — 2027-01-01 UTC

Window: 2027-01-01 00:00:00 to 2027-01-02 00:00:00 UTC (end exclusive).

[View in historical archive](https://silent.engineer/attack-box/findings/?day=2027-01-01) | [All findings](https://silent.engineer/attack-box/findings/)

## Public request capture

| Observation | Count |
|---|---:|
| Capture records | 25599 |
| Known operator or host | 0 |
| Local or unknown peer | 0 |
| Outside HTTP requests | 25599 |
| Distinct outside addresses | 673 |

## Outside request details

| Observation | Count |
|---|---:|
| Environment-file requests | 957 |
| Version-control probes | 140 |
| WordPress probes | 106 |
| AI discovery probes on unmatched routes | 866 |
| Model-list requests | 2689 |
| Generation or chat requests | 3426 |
| HTTP 2xx | 16354 |
| HTTP 4xx | 8691 |
| HTTP 5xx | 6 |
| Other HTTP status | 548 |

## Host security logs

| Observation | Count |
|---|---:|
| Retained Falco events | 25 |
| OUTPUT-DROP: | 1230 |
| CONTAINER-EGRESS-BLOCK: | 14123 |
| METADATA-BLOCK: | 0 |
| METADATA-BLOCK-OUT: | 11 |

Request categories select known routes and probes. They do not cover every request. HTTP status counts cover every outside request. Addresses are not people.

Host counts come from the retained Falco file and kernel journal. They are not linked to individual requests. Counts exclude undated Falco rows and connections that ended before HTTP. Retention and capture gaps can reduce totals. These logs do not establish exploit success.

<!-- end daily totals -->

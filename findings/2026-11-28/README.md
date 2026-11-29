# Daily findings — 2026-11-28 UTC

Window: 2026-11-28 00:00:00 to 2026-11-29 00:00:00 UTC (end exclusive).

[View in historical archive](https://silent.engineer/attack-box/findings/?day=2026-11-28) | [All findings](https://silent.engineer/attack-box/findings/)

## Public request capture

| Observation | Count |
|---|---:|
| Capture records | 7497 |
| Known operator or host | 219 |
| Local or unknown peer | 0 |
| Outside HTTP requests | 7278 |
| Distinct outside addresses | 509 |

## Outside request details

| Observation | Count |
|---|---:|
| Environment-file requests | 2668 |
| Version-control probes | 249 |
| WordPress probes | 234 |
| AI discovery probes on unmatched routes | 250 |
| Model-list requests | 145 |
| Generation or chat requests | 209 |
| HTTP 2xx | 3662 |
| HTTP 4xx | 3522 |
| HTTP 5xx | 0 |
| Other HTTP status | 94 |

## Host security logs

| Observation | Count |
|---|---:|
| Retained Falco events | 1468 |
| OUTPUT-DROP: | 2883 |
| CONTAINER-EGRESS-BLOCK: | 5061 |
| METADATA-BLOCK: | 0 |
| METADATA-BLOCK-OUT: | 11 |

Request categories select known routes and probes. They do not cover every request. HTTP status counts cover every outside request. Addresses are not people.

Host counts come from the retained Falco file and kernel journal. They are not linked to individual requests. Counts exclude undated Falco rows and connections that ended before HTTP. Retention and capture gaps can reduce totals. These logs do not establish exploit success.

<!-- end daily totals -->

## Case study

[Twelve chat requests on one port](chat-body-limit.md): eight exceeded the request-body limit; four received synthetic success responses.

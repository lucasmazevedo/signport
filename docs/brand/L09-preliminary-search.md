# L09 — preliminary SignPort name search (09/12/2026)

Authorized by maintainer decision D-R09: preliminary trademark, domain and namespace research only. No registration, domain purchase, namespace reservation or paid service was used. This is not a legal clearance or a trademark opinion. The availability of a domain or package name says nothing about trademark rights.

**Outcome: L09 is not resolved. It is blocked pending a maintainer decision.** A materially similar name is in commercial use for an e-signature and identification service in the same field (item 1 below), and a UK trade-mark application for SIGNPORT that covers software classes was reported (item 2). The official trade-mark databases (INPI, WIPO, UK IPO) could not be queried by automated means and still need a manual search.

Search date: 2026-12-09 (UTC, from 12:38). Terms: `signport`, `sign-port`, `"sign port"`, plus the namespace variants listed per source. Results are as observed on that date.

## Potential conflicts that need a maintainer decision

| # | Finding | Kind | Field | Evidence |
|---|---|---|---|---|
| 1 | **Signport** by Knowit, a Swedish e-signature and e-identification service with an API for PDF and XML signing, built to the eIDAS and Swedish DIGG frameworks, in production use (Hogia Signit, EKN) | Product name of an operating commercial service. Trade-mark status not established | **Same field** (signature services, PDF signing API) | https://knowit.eu/services/connectivity/security/signport ("Independent Signature Service: Signport is a Swedish-developed solution for secure identification and e-signatures…"); case study https://www.knowit.eu/cases/hogia-signit-secures-the-future-of-advanced-e-signatures-with-99.999-annual-uptime |
| 2 | **SIGNPORT**, UK application UK00004284225, filed 27/10/2025, classes 9, 35, 36, 38, 41, 42 | Trade-mark **application** reported in the UK Trade Mark Journal No. 2025/045 (07/11/2025). Owner, specification and current status not verified | Classes 9 and 42 cover software and IT services | Web search result for https://www.ipo.gov.uk/t-tmj/tm-journals/2025-045/UK00004284225.html. Direct access returned HTTP 403 and the UK IPO case search requires a CAPTCHA, so the entry was **not verified at the source** |
| 3 | **Signport – Client Sign-off PDF & Excel Export for Jira**, a commercial closed-source Atlassian Marketplace app (public repository `Chenptever/signport-for-jira`, created 23/11/2026) | Product and repository name. Trade-mark status not established | Related (document sign-off and PDF export) | https://github.com/Chenptever/signport-for-jira |

## Other observations

| Finding | Kind | Assessment |
|---|---|---|
| signport.com (registered 2000-03-26, NameCheap) serves "SignPort", a booking service connecting deaf users with BSL interpreters. sign-port.com (registered 2025-03-20) serves the same site | Domain registrations and a business or product name | Different field (sign-language interpreting). Confusion risk lower, but the name is in use |
| GitHub repositories `TnTBass/signport` and `approved-mc-mods/signport` (Minecraft teleport-sign mods), `LittleKing2005/SignPort` (2013, empty description), Minecraft "SignPortal(s)" plugins | Software repository names | Unrelated field |
| `lucasmazevedo/signport` | This project | — |

## Sources, queries and limitations

| Source | Query (exact) | Result | Limitations |
|---|---|---|---|
| INPI (Brazil), https://busca.inpi.gov.br/pePI/ | not run | **Not performed.** The search needs an interactive pePI session (login or anonymous session form) | Must be done manually by the maintainer: marca `SIGNPORT`, `SIGN PORT`, radical search, classes NCL 9, 42 and 45 |
| WIPO Global Brand Database, https://branddb.wipo.int/ | `brandName=signport` | **Not performed.** The service returned a CAPTCHA challenge | Manual search needed, including the EU, Sweden, the UK, the US and Brazil |
| UK IPO | `UK00004284225` (case page and journal) | HTTP 403 and CAPTCHA | Known only from a search-engine snippet (item 2) |
| TMview / EUIPO | `signport` | Request rejected by the service | Manual search needed |
| Web search (general) | `"Signport" digital signature OR e-signature OR document signing software`; `"SignPort" trademark`; `"Signport" assinatura digital OR assinatura eletrônica OR certificado digital`; `Signport e-signature Sweden company signport.se` | Items 1 and 2. No Brazilian use found | Search-engine coverage is partial |
| GitHub (`gh api`) | users `signport`, `sign-port`, `SignPort-org`, `signportio`; repository search `signport` (14 results) and `"sign-port"`; user search `signport` | User and organization names `signport` and `sign-port`: not found (HTTP 404). Repositories as listed above | "Not found" may also mean a reserved or suspended name |
| npm registry | `signport`, `sign-port`, `@signport/sdk`, `@signport/browser`, `@signport/protocol`; search `text=signport` | All HTTP 404; search returned no package | The `@signport` scope (organization page) returned HTTP 403 and was not determined |
| PyPI (JSON API) | `signport`, `sign-port`, `signport-engine`, `signport_engine` | All HTTP 404 | A 404 does not exclude names that are reserved or prohibited |
| Packagist | `signport/sdk-php`, `signport/signport`; vendor `signport`; search `signport` | Packages 404; vendor has no packages; search only matched unrelated `signpost*` packages | — |
| NuGet, crates.io | search `signport` | 0 results | — |
| RDAP (registry servers) | signport.com, .net, .org, .com.br, .dev, .app, .io, .ai, .tech, .se, .eu; sign-port.com | Registered: signport.com, sign-port.com. No RDAP object (HTTP 404): .net, .org, .com.br, .dev, .app, .io, .ai. .tech: HTTP 403, not determined. signport.se and signport.eu (via rdap.org, since the .se RDAP server did not answer): HTTP 404, but rdap.org may not serve these TLDs, so not determined | A missing RDAP object usually means not registered. Not checked for premium or reserved status |

## Decision required (maintainer)

Before L09 can be closed, the maintainer needs to decide, with professional advice if wanted, among options such as: keep the name for the source-only pre-release with the conflict recorded as an accepted risk; change the project name before publication; or complete the official database searches (INPI, WIPO, EUIPO, UKIPO) first. This document does not recommend a legal position.

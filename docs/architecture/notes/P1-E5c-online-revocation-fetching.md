# P1/E5c — Secure online revocation fetching

Date: 30/11/2026. Branch `feat/engine-validation`, on top of E5b (`db74de6`…`d0d30fc`). Plan: `docs/plans/P1-E5-E6-validation-incremental-signatures.md` (§17, D1/D11/D12). Synthetic servers, resolvers and certificates only; the CI never contacts an external host.

The review items NET-R01 to NET-R05 are answered in [Review verifications](#review-verifications-net-r01net-r05). The later review E5-REV-01 to E5-REV-04 (two-phase online validation, evidence consolidation, budget accounting, DNS cancellation) is in `P1-E5-review.md`.

## Architecture
| Module | Role |
|---|---|
| `network/policy.py` | `EgressPolicy`: URL rules and the address allowlist; `EgressDenied` |
| `network/client.py` | `GuardedResolver`, `GuardedConnector`, `GuardedHttpClient` (one per validation), `FetchLimits`, the process-wide `PROCESS_SLOTS`, `FetchFailed` |
| `network/fetchers.py` | `GuardedCRLFetcher`, `GuardedOCSPFetcher`, `RefusingCertificateFetcher` (AIA disabled), `GuardedFetchers` (one validation's fetchers + its fetched evidence) |
| `validation/context.py` | The factory passes `allow_fetching=True`, `fetchers=<guarded>` and `moment=None` **only** when guarded fetchers are given; otherwise it stays offline. `fetcher_backend` is never passed |
| `validation/certificate.py`, `validation/signatures.py` | Accept the fetchers; everything fetched is added to the evidence classified by E5a |
| `validation/service.py` | `ValidationService` and `CertificateService` go online only when `ENGINE_REVOCATION_FETCH=on` **and** the validation is at the current time. `NetworkOptions` (policy, resolver, TLS context) is a test-only injection point, never configurable from the environment |

`signport_engine.network` is the **only** package allowed to import `aiohttp`, `socket`, `ssl` or `urllib` (AST test). The one other exception is `socket.gethostname` in `service.py`.

## Network policy
- **Schemes:** `http` and `https` only. `ftp`, `file`, `ldap`, `gopher` and every other scheme are refused.
- **URL:**
  - refused: user info (credentials), fragments, a missing host, more than 2048 bytes, labels longer than 63 characters or hosts longer than 253, invalid IDNA;
  - accepted names are IDNA-normalised and lowercased.
- **Ports:** 80 and 443 only.
- **IP literals:** checked by the URL policy itself, because aiohttp does **not** call the resolver for literals. Legacy numeric forms (`2130706433`, `0x7f.1`, `127.1`, octal) are refused.
- **Addresses:** an allowlist, NET-R01 below.
- **DNS:** a controlled resolver. **Every** returned address must be allowed: one forbidden answer rejects the whole resolution. An empty or malformed answer is refused, and the lookup has its own timeout.
- **Connections:** four layers, NET-R02 below.
- **Hostname, Host header, SNI and TLS:** aiohttp connects to the resolved IP and keeps the URL host for the `Host` header, SNI and certificate hostname verification. The **system** CA store is used for the HTTPS transport only; signature trust remains the explicit bundle.
- **Disabled:**
  - redirects: `allow_redirects=False`, any 3xx is a failure, and `ENGINE_REVOCATION_MAX_REDIRECTS` must be 0;
  - environment proxies (`trust_env=False`);
  - cookies (`DummyCookieJar`);
  - **compression**, NET-R04;
  - AIA (`caIssuers`) fetching;
  - certvalidator's default fetchers (which follow redirects and read without limits).

## Configuration (all optional; online fetching is off by default)
| Variable | Default |
|---|---|
| `ENGINE_REVOCATION_FETCH` | `off` (`on` enables current-time online fetching) |
| `ENGINE_REVOCATION_REQUEST_TIMEOUT_MS` | 10000 |
| `ENGINE_REVOCATION_TOTAL_TIMEOUT_MS` | 30000 (per validation; includes every wait) |
| `ENGINE_REVOCATION_CONCURRENCY` | 4 (per validation) |
| `ENGINE_REVOCATION_MAX_REQUESTS` | 20 (attempts per validation) |
| `ENGINE_REVOCATION_MAX_CRL_BYTES` | 16 MiB (per response) |
| `ENGINE_REVOCATION_MAX_OCSP_BYTES` | 256 KiB (per response) |
| `ENGINE_REVOCATION_MAX_TOTAL_RAW_BYTES` | 32 MiB (per validation, all responses together) |
| `ENGINE_REVOCATION_MAX_TOTAL_DECODED_BYTES` | 32 MiB (per validation; equal to raw while compression is disabled) |
| `ENGINE_REVOCATION_PROCESS_CONCURRENCY` | 16 (one counter for the whole process) |
| `ENGINE_REVOCATION_MAX_REDIRECTS` | must be 0 if set |

## Integration with the ValidationContext and E5a
- **Two phases (E5-REV-01/02):**
  1. an online **collection** pass gathers evidence, and its verdicts are discarded;
  2. the **definitive** evaluation is **offline**, over supplied plus collected evidence, at one instant taken after every fetch. The library, the classification and the report all use that instant.
- **Explicit CRL collection:** the collection pass also fetches the CRLs every certificate on the path declares, even when certvalidator stops at an OCSP "good" and does not ask for them (spike S1 online).
- **Failed collection:** a failure of the collection pass does not prevent the definitive evaluation of what was gathered.
- **What fetchers do:** they only obtain evidence. They never decide validity.
- **Classification:** every CRL and OCSP response fetched is classified exactly like supplied evidence (authenticity, authorisation, scope, date coherence, permanent revocation vs suspension, conflicts). The library verdict remains authoritative and is never promoted.
- **OCSP:** requests are built by certvalidator's `format_ocsp_request` (CertID, with a nonce, unsigned). Responses are processed by `process_ocsp_response_data`, which checks the nonce when the responder echoes one.
- **Failures:** a source that is unavailable, slow, blocked by policy, oversize, compressed or redirected makes the item missing. The result is then `indeterminate` (`REVOCATION_SOURCE_UNAVAILABLE`) or, for items fetched but not usable, `…_EVIDENCE_INVALID` / `…_NOT_CURRENT`. It is **never** `valid`.
- **Historic validation** (`CertificateService.validate(validation_time=…)`) never fetches (D11).
- **Reports:** `revocation_source="online"`, and the digests of the fetched evidence are sealed in the report context.

## Review verifications (NET-R01–NET-R05)
### NET-R01 — IPv6 and special addresses
**Status:** changed. The address check was an `is_global` check plus a blocklist, and it normalised IPv4-compatible, 6to4, Teredo and NAT64 forms to their embedded IPv4. It is now an allowlist (`EgressPolicy.address_allowed`, `network/policy.py`).

- **IPv4:** `is_global` **and** outside an explicit list of special ranges:
  - private, CGNAT (100.64/10), loopback, link-local and metadata;
  - IETF 192.0.0/24, documentation (192.0.2/24, 198.51.100/24, 203.0.113/24) and benchmarking (198.18/15);
  - AS112 (192.31.196/24, 192.175.48/24), AMT (192.52.193/24) and the 6to4 relay (192.88.99/24);
  - multicast, reserved and broadcast.
  - `is_global` alone is not enough: AS112, AMT, `2001:3::/32` and `2001:20::/28` are "global" for `ipaddress` and are refused (`test_is_global_alone_is_not_the_criterion`).
- **IPv6:** native global unicast only. The address must be inside `2000::/3` **and** outside `2001::/23` (IETF assignments, including Teredo `2001::/32`, benchmarking and ORCHID), `2001:db8::/32`, `2002::/16` (6to4) and `3fff::/20` (documentation).
  - Everything outside `2000::/3` is therefore refused: unspecified, loopback, IPv4-compatible `::/96`, NAT64 `64:ff9b::/96` and `64:ff9b:1::/48`, discard `100::/64`, ULA, link/site-local, multicast, SRv6 `5f00::/16`.
- **IPv4-mapped** (`::ffff:a.b.c.d`): normalised, and the IPv4 address is checked.
- **IPv4-compatible, 6to4, Teredo, NAT64:** refused outright, even when the embedded IPv4 address is public (`test_ipv4_mapped_is_normalised_and_translation_forms_are_refused`, the `FORBIDDEN` list).
- **Zone identifiers** (`%eth0`, non-zero `scope_id`): refused in DNS answers, in URL literals and in socket addresses (`test_zone_identifiers_are_refused`, `test_candidates_come_from_one_resolution_of_that_host`).
- **Limitation:** network-specific NAT64 prefixes (RFC 6052 "NSP") or other site-specific translation prefixes inside `2000::/3` cannot be recognised by the application. If the Engine host sits behind such a translator, an internal IPv4 address could be reachable through a public-looking IPv6 address. Infrastructure egress filtering (firewall/egress proxy, P8) remains the required outer layer. The application policy is defence in depth, not a substitute.

### NET-R02 — Validation before the connection
**Status:** strengthened. Before this change, the guarantee was "the resolver refuses forbidden answers" plus a check after the connection. Now no forbidden or unauthorised address reaches `connect()`, and the post-connection check is the last of four layers (`network/client.py`):

1. **`GuardedResolver.resolve`.** One resolution per connection (`use_dns_cache=False`, `force_close=True`). Every answer must be allowed. Each resolution is recorded as one immutable set per host (`resolutions[host]`). IP literals never reach the resolver; the URL policy has checked them.
2. **`GuardedConnector.precheck`, before connecting** (inside the `_wrap_create_connection` override). **All** candidates aiohttp is about to try, which are the Happy Eyeballs candidates, must be allowed **and** belong to **one single** recorded resolution of that same host, or be the URL's own literal. Mixing two resolutions, using a resolution of another host, an unresolved address, an empty list or a zone identifier are all refused.
3. **`socket_factory`** (public aiohttp/aiohappyeyeballs API). Every socket Happy Eyeballs creates is checked against the candidates bound to *this* request through a `ContextVar`, which the racing tasks inherit. A refusal raises before the socket exists, so there is nothing to close.
4. **Effective peer, after TCP/TLS and before any HTTP byte.** The peer must be one of the candidates of that call; otherwise the transport is closed.

Layers 2 and 4 use aiohttp's private `_wrap_create_connection`, which is pinned with aiohttp 3.14.5. The tests below defeat the earlier layers one by one to show that each later layer still holds. They fail if the hook is no longer called.

| Requirement | Evidence |
|---|---|
| Nothing forbidden reaches `connect`, even with Happy Eyeballs | `test_peer_must_be_an_address_authorised_for_that_host`: no socket created; `test_forbidden_resolutions_are_refused`: the server sees nothing |
| `socket_factory` as an extra layer | `test_socket_factory_refuses_when_the_precheck_is_bypassed` |
| Post-connect check kept, before the request | `test_effective_peer_is_checked_before_the_request` (also the hook-change detector) |
| Candidates bound to the operation's resolution | `test_candidates_come_from_one_resolution_of_that_host` |
| Concurrent resolutions of one hostname | `test_concurrent_resolutions_of_the_same_host_stay_separate` |
| No second DNS resolution; literals not resolved | `test_exactly_one_resolution_per_request_and_none_for_literals` |
| DNS rebinding | `test_dns_rebinding_cannot_redirect_the_connection` |
| Rejected sockets closed / no leaks | Layer 3 creates no socket; layer 4 closes the transport; aiohappyeyeballs closes losing Happy Eyeballs sockets; `ResourceWarning` is an error in the suite |
| Hostname, Host, SNI, TLS | `test_tls_hostname_sni_and_verification`, Host assertions in `test_online_crls_are_fetched_and_classified` and `test_exactly_one_resolution_per_request_and_none_for_literals` |

**Not covered by a test:** cancelling the alternative connections of a real multi-address Happy Eyeballs race. The lab only listens on 127.0.0.1, so a race between two reachable addresses cannot be reproduced. This behaviour is aiohappyeyeballs' own; it closes the losing sockets (`impl.py`, `_connect_sock`).

### NET-R03 — Cumulative limits
**Status:** added, then made exact by E5-REV-03. `_Budget` keeps a per-validation counter of raw bytes and of delivered (decoded) bytes, 32 MiB each by default and configurable.
- Every chunk the stream delivers is counted first, including the one that causes a rejection.
- An exhausted budget refuses new attempts.
- A `Content-Length` beyond the remaining budget is refused unread.

What is and is not counted is listed in `P1-E5-review.md`.

- **Concurrency safety:** the budget is touched only from the event-loop thread, with no `await` between the check and the update, so it stays consistent under concurrent requests (`test_cumulative_byte_budget_is_shared_by_concurrent_requests`, parametrised for each of the two limits).
- **Individual limits unchanged:** CRL 16 MiB, OCSP 256 KiB, 20 attempts, concurrency 4 per validation and 16 per process, 10 s per request, 30 s global.

### NET-R04 — Decompression
**Status:** simplified. Compression is now **disabled**:
- the client sends `Accept-Encoding: identity`;
- `auto_decompress=False`;
- any `Content-Encoding` other than `identity` is refused before the body is read;
- nothing is ever inflated, so a compression bomb has nothing to expand.

`test_size_limits_and_compression` covers:
- an oversized `Content-Length`;
- chunked transfer with no declared length;
- a gzip bomb, both with and without a declared length;
- truncated gzip, concatenated gzip members and gzip with trailing bytes;
- `deflate`, `br` and `identity, gzip`;
- an oversized header, which aiohttp's parser limit rejects;
- a truncated body.

`test_bytes_beyond_the_declared_length_are_never_read` covers bytes sent beyond the declared length.

### NET-R05 — Time budget
**Status:** fixed. Previously the global deadline was computed before the wait for a process slot, so waiting for the process slot and the semaphore could overrun it.

- **One deadline per request covers everything.** Each `fetch` runs under `asyncio.timeout(remaining)`, computed from the per-validation deadline. That timeout covers the process-slot wait, the semaphore, DNS, connect, TLS and read. Each request also keeps its own 10-second timeout (`test_global_deadline_covers_waiting_and_dns`).
- **Attempts count when they start,** whether they succeed or fail (`test_failed_attempts_count_against_the_request_budget`).
- **Process limit:** `PROCESS_SLOTS` is now **one** counter for the whole process. It was previously keyed by limit value, so clients configured with different limits did not share it. Slots are released on success, failure and cancellation (`test_process_slots_are_shared_and_released_on_cancellation`, `test_cancellation_while_waiting_for_the_semaphore`, `test_cancellation_closes_the_session`).

## Privacy
- **OCSP:** each request sends the responder the **CertID** of the certificate being checked: SHA-1 hashes of the issuer name and key, and the serial number. It also sends a random nonce. The request is unsigned and carries no requestor name. The responder therefore learns that this Engine checked that certificate, at that moment, from the Engine's IP address.
- **CRL:** the download reveals only which CA's CRL was requested.
- **Preserved:**
  - online fetching is **off by default**;
  - the **PDF never leaves** the Engine;
  - no telemetry, no cookies, no credentials;
  - `User-Agent: SignPort-Engine`, with no version or host details.
- **Logs:** neither `network/` nor `validation/` logs. Error messages from the network layer are fixed strings that contain neither URLs nor response bodies. `attempted_urls` stays in memory and is never reported.
- **Test:** `test_only_the_ocsp_request_leaves_the_engine` checks the bodies and headers the lab receives during a full online validation.

## SSRF threat model
| Threat | Control | Test |
|---|---|---|
| URL in an attacker certificate pointing at an internal service, cloud metadata or loopback | Address allowlist at URL level (literals) and at resolution level (names) | `test_forbidden_urls`, `test_forbidden_resolutions_are_refused`, `test_ip_literals_are_checked_without_the_resolver` |
| Alternative IP encodings (decimal, hex, octal, IPv4-mapped/compatible, 6to4, Teredo, NAT64, zones) | Legacy numeric hosts refused; mapped addresses normalised; translation forms and zones refused | `test_forbidden_addresses`, `test_ipv4_mapped_is_normalised_and_translation_forms_are_refused`, `test_zone_identifiers_are_refused` |
| DNS returning several answers, one internal | Every answer must be allowed | `test_every_resolved_address_must_be_allowed`, `["127.0.0.1", "10.0.0.1"]` case |
| DNS rebinding / time-of-check vs time-of-use | One resolution per connection; candidates bound to it; `socket_factory`; effective-peer check | the NET-R02 table above |
| Redirect to an internal URL | Redirects never followed | `test_redirects_are_never_followed`, `test_any_redirect_status_is_a_failure` |
| Proxy from the environment | `trust_env=False` | `test_environment_proxies_are_ignored` (a lab proxy receives nothing) |
| Credentials, non-HTTP schemes, unusual ports | URL policy | `test_forbidden_urls` |
| Resource exhaustion (huge body, compression, slow server, many URLs) | Per-response and cumulative sizes, compression disabled, timeouts, a global deadline covering waits, attempt budget, concurrency limits | `test_size_limits_and_compression`, `test_cumulative_byte_budget_*`, `test_request_timeout`, `test_dns_timeout`, `test_global_*`, `test_concurrency_per_validation_and_per_process` |
| Unverified TLS or wrong host | Default verification, SNI, hostname check | `test_tls_hostname_sni_and_verification` |
| Bypass through other fetchers or AIA | Only the guarded fetchers; AIA refused; default backend never built (AST test plus a runtime guard that fails on it) | `test_aia_issuers_are_never_fetched`, hygiene tests |
| False `valid` from fetched evidence | E5a classification of every fetched item | `test_fetched_evidence_goes_through_e5a_controls`, `test_unavailable_sources_are_never_valid` |
| Leaked sessions, sockets or slots on cancel | Async context manager; shielded close; slot released in `finally`; warnings are errors | `test_cancellation_*`, `test_process_slots_*` |

The offline guard (`no_network`) still covers every offline validation test. The online tests use `lab_network_only`: connections only to the loopback lab servers, and any real DNS lookup, default certvalidator fetcher or trust fallback fails the test.

## Dependencies and licences
- **Added:** `aiohttp==3.14.5` promoted to a direct dependency. Its licence is `Apache-2.0 AND MIT` (the MIT part is the vendored llhttp parser). It was already locked as a transitive dependency of pyhanko-certvalidator.
- **Lockfile:** the `uv.lock` change is two lines (the direct requirement); no other package changed.
- **Transitive dependencies,** all already locked, from installed metadata:

  | Package | Version | Licence |
  |---|---|---|
  | aiohappyeyeballs | 2.7.1 | PSF-2.0 |
  | aiosignal | 1.4.0 | Apache-2.0 |
  | attrs | 26.1.0 | MIT |
  | frozenlist | 1.8.0 | Apache-2.0 |
  | multidict | 7.2.1 | Apache-2.0 |
  | propcache | 0.5.4 | Apache-2.0 |
  | yarl | 1.25.1 | Apache-2.0 |
  | idna | 3.20 | BSD-3-Clause |

  All are permissive and compatible with the Engine's AGPL-3.0-or-later. Nothing is copied into the permissively licensed SDKs.
- **No** new development dependency: the lab uses the standard library HTTP server.
- **SPEC §25.2** updated (HTTPX → aiohttp, D1).

## Mutation checks (E5c)
| ID | Mutation | Result |
|---|---|---|
| C01 | redirects followed | detected |
| C02 | environment proxies honoured | detected |
| C03 | only the first DNS answer checked | detected |
| C04 | IPv4-mapped not normalised | detected |
| C05 | IP literal not checked in the URL | detected |
| C06 | legacy numeric host accepted | detected |
| C07 | port not restricted | detected |
| C08 | credentials in URL accepted | detected |
| C09 | scheme not restricted | detected |
| C10 | effective peer not checked | detected |
| C11 | per-response size limit removed | detected |
| C12 | candidates not tied to a resolution | detected |
| C13 | compressed responses accepted | detected |
| C14 | declared length not checked | detected |
| C15 | 3xx treated as success | detected |
| C16 | request budget not enforced | detected |
| C17 | time budget not enforced | detected after an added assertion |
| C18 | per-validation concurrency removed | detected |
| C19 | process concurrency removed | detected |
| C20 | certvalidator default fetchers used | detected |
| C21 | historic validation fetches | detected |
| C22 | online fetching on by default | detected |
| C23 | fetched evidence not classified | detected |
| C24 | redirect configuration accepted | detected |
| C25 | DNS answers with forbidden addresses accepted | detected |
| C26 | zone identifiers accepted | detected |
| C27 | 6to4 not blocked | detected after an added structural test |
| C28 | Teredo/IETF 2001::/23 not blocked | detected |
| C29 | IPv6 not restricted to 2000::/3 | detected |
| C30 | IPv4 decided by is_global alone | detected |
| C31 | socket factory check removed | detected |
| C32 | cumulative raw budget removed | detected |
| C33 | cumulative decoded budget removed | detected |
| C34 | global deadline excludes waits | detected |
| C35 | failed attempts not counted | detected |
| C36 | process slot leaked on failure/cancel | detected |

36/36 detected. The `src/` tree was restored byte-identical after every run.
- **C17:** the up-front time check is also enforced by the per-request global timeout. The added assertion makes sure a request refused for time is not counted as an attempt.
- **C27:** 6to4 is also refused by `is_global`. `test_translation_prefixes_are_blocked_explicitly_not_by_is_global` makes sure the explicit list covers every translation prefix, so the decision does not rest on `is_global` alone.

Re-run after the NET-R changes:
- E5a: 32/32 detected, after N55 was retargeted to `allow_fetching=fetchers is not None`.
- E5b: 30/30 detected.

The E5 total was 98 mutations, all detected. After the E5-REV review the batteries are E5a 32, E5b 30 and E5c 47 (109). C23 was retargeted and C37–C47 were added; see `P1-E5-review.md`.

## Residual risks and limitations
- **Site-specific translation prefixes** (NET-R01): a network-specific NAT64 or other translation inside `2000::/3` cannot be recognised by the application. Infrastructure egress filtering is needed (P8).
- **Private aiohttp hook** (NET-R02): layers 2 and 4 depend on `_wrap_create_connection`. The version is pinned, a test fails if the hook is not called, and layers 1 and 3 use public APIs.
- **Happy Eyeballs:** cancelling a real multi-address race is aiohappyeyeballs' behaviour and is not reproduced in the lab.
- **Compression disabled:** a server that ignores `Accept-Encoding: identity` and compresses anyway makes its evidence unavailable (`indeterminate`), never `valid`.
- **Transport trust:** HTTPS uses the system CA store for the **transport** only. A compromised system store affects availability and confidentiality of the fetch, not the validity decision, because CRL/OCSP authenticity is verified against the signature trust bundle.
- **DNS:** the resolver trusts the host's DNS but validates every address. A compromised resolver can only point at allowed public addresses, which then must still serve authentic evidence.
- **Process limit:** process-wide concurrency is per Engine process. Several processes multiply it.
- **Privacy:** OCSP reveals the checked certificate to its responder (see Privacy). Fetching is off by default.
- **Availability:** OCSP for certificates without AIA, delta CRLs and indirect CRLs remain unsupported (E5a). There is no cross-validation cache; each validation fetches again, within its budget.
- **Not exhaustive:** online collection is not an exhaustive query of every revocation source (`P1-E5-review.md`, E5-REV-02).
- **Cancellation and clock skew:** cancelling a validation does not interrupt a pending system DNS lookup; its result is discarded. Responder clock skew ahead of the Engine yields `NOT_CURRENT`, and no tolerance is applied.

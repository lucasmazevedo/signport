<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# ADR-0026 — Remote synthetic homologation: a staging mode with named capabilities

Status: architecture accepted by the maintainer on 27/12/2026, under the conditions below. The mode is implemented as described here; the CI runs it with the images and composition in `infrastructure/homolog`, and no server does. The deployment needs its own authorization.

## Conditions of acceptance

1. `staging` is closed by default.
2. Access starts restricted by address.
3. App and Console on distinct origins.
4. Synthetic data only.
5. Reach: accounts, synthetic documents, requests and certificate selection.
6. No operational signing from the remote Hub; `OperationalSigning` stays false.
7. The KMS waiver is for this homologation only.
8. No private key of a user is stored on the server. What the server does hold is stated in item 3.
9. No development configuration is exposed publicly.
10. Credentials and data are fully segregated from the future production.

Where the text below and a condition differ, the condition prevails.

## Context

One server will host the homologation and, later, after a controlled transition, production. The Hub has no mode for it. `production` refuses every authorization action (`OperatingMode::modeRefusalReason`). `development` allows them and also relaxes what a public server must not relax: plain HTTP towards the Engine, laboratory finalization, and a local framework environment. `testing` refuses outside the test suite. ADR-0024 waives KMS or HSM custody only for a Hub reached as `https://localhost`.

The clients also limit what a remote Hub can do. The product's Desktop composes no signer (`StageGates.OperationalSigning` is false), and both test hosts accept only a loopback issuer. A remote homologation can therefore reach certificate selection, and cannot sign.

## Decision

**1. A mode `staging`, refused unless everything around it is right.** `Mode::Staging` is usable only when `APP_ENV` is `staging` in both the runtime and the configured environment, `APP_DEBUG` is false, issuer and Console origins are `https`, distinct, not loopback and equal to an exact list in the configuration, registration is closed and laboratory finalization is off. Anything else refuses, like an unknown mode today, and the server then answers every route with 503, accounts and uploads included. `APP_ENV=staging` with any other mode also refuses.

**2. Closed by construction, opened by name.** Today most callers ask only whether `modeRefusalReason()` is null, and read that as "development or testing". A new mode that returned null there would silently open the laboratory finalization, result admission, Engine dispatch, reconciliation, secret administration and more. So `staging` **keeps** a refusal in `modeRefusalReason()`, and a separate question, `capabilityRefusalReason(Capability)`, opens what the table lists. A caller that is not changed stays closed.

| Capability | production | staging | development |
|---|---|---|---|
| Identity, keys, invitations, requests | no (unchanged) | yes | yes |
| Upload and reading of synthetic documents | as today: no mode check | yes | yes |
| Certificate selection through the browser | no | yes | yes |
| Signing authorization issue and consumption | no | no, until item 5 | yes |
| Laboratory finalization | no | no, until item 5 | yes |
| `LaboratorySelection` | no | no | no (testing only) |
| Result admission, finalizer, reconciliation, incident and recovery commands | no | no, until item 5 | yes |
| Engine dispatch | no | certificate and document inspection, if selection needs it; nothing that creates a preparation | yes |
| Holder-policy sandbox (`UnimplementedHolderPolicy`) and `lab-` trust bundles | no | no, until item 5 | yes |
| Synthetic development credits | no | no: `self_hosted` counts and does not limit | yes |
| Plain HTTP to the Engine (amends EXC-01) | no | only to a private IP literal on an internal network | as today |
| Development server, debug output | no | no | yes |

**3. Key custody.** The waiver of ADR-0024 is extended to this one installation, for keys generated on it, trusted by no other installation and destroyed at the transition. The risk is stated: whoever reads the server's files can issue authorizations for clients that trust this Hub. It is acceptable because those clients hold synthetic certificates only and nothing signs remotely. The requirement is unchanged for production.

Private keys on the server: the Hub's authorization keys; the web server's TLS keys; and, sealed, the issuing key of the synthetic PKI. The running Engine does not need that key, so `issuer.sh` encrypts it to the maintainer's public key and, once the maintainer proves that the copy opens, removes it from the Engine's volume; the server is not opened before that; issuing a certificate takes the maintainer's private key, and the key in clear exists only in memory for that moment. The root key is never written. The PKI is used by no other installation and never in production. None belongs to a user: a signer's key is created on the signer's computer, which sends a request only.

**4. Isolation.**
- App and Console on separate hosts, each an exact origin. No wildcard in CORS, CSP, cookies, trusted hosts or extension origins. Session cookies stay host-only, `Secure`, `SameSite=Strict`; CSRF and CSP are not changed.
- Issuer and audience are compared exactly, as today. The issuer is part of what an installation trusts, so a new domain is a new installation for the clients.
- The Engine and PostgreSQL publish no port. PostgreSQL has no network: the Hub reaches it through a Unix socket, which its transport rule already accepts as local.
- The Engine runs with the laboratory PKI and its test launcher, in the Engine's `test` profile, on a network without a route to the internet. Only the Hub reaches it. This is the one development component on the server, and it is not exposed.
- PHP-FPM listens on a Unix socket shared with the web container only: FastCGI has no authentication, and a compromised Engine must not reach it.
- The mail catcher relays nothing. This rests on its configuration: its network is not closed, because its page is read through a published local port.
- The settings of `hub.env.template` are those of `development`, for the CI only. A server refuses to start with them: the deployment accepts `staging` and nothing else.
- Synthetic data only. No real certificate is used on or against this server, and the pilot of ADR-0025 (pull request #145, integrated on 29/12/2026) stays on `https://localhost`.

**5. Signing against the remote Hub is a separate decision.** It needs a test host that accepts one exact non-loopback issuer, fixed when it is registered. That widens a control ADR-0024 relies on, so it is not proposed here.

**6. Access.** An allow-list of addresses in the reverse proxy, refused by default, on top of the Hub's own sign-in with closed registration.

## Alternatives

| Access control | For | Against |
|---|---|---|
| Address allow-list (chosen to start) | No client software; does not touch the application or the extension | Home addresses change; a shared address admits its neighbours |
| WireGuard on the server | Strong; independent of the person's address; good for several testers | One client per device; the public names must resolve to the private address inside the tunnel |
| HTTP Basic in the proxy | Simple | Competes with the application's `Authorization` header and breaks extension requests |
| Client certificates (mTLS) | Strong | The browser's certificate prompt is confused with the signing certificate, which is what is being tested |
| Cloudflare Access | Identity-based | Needs the proxy mode, so a third party ends TLS and sees the content |

Move to WireGuard with the second tester, or when the address changes often enough to be a nuisance.

Running `development` on the server behind the allow-list was rejected: one wrong line in the proxy would publish it. A second server was rejected by the maintainer for now.

## Security and licensing impact

A change to security controls, to be reviewed as one: `OperatingMode` and **every** caller of `modeRefusalReason()`, `refusalReason()` and `mode()`. It amends EXC-01 and widens the custody waiver of ADR-0024. New base images: PHP-FPM 8.4, nginx, Node (build only), Python, Mailpit, all by digest. `OperationalSigning` stays false and the PKCS#11 allow-list empty.

## Consequences

- The laboratory's revocation evidence lasts seven days, which inspection of a certificate does not use. Its policy basis lasts 60 days, after which the Engine stops being ready: the synthetic PKI is then created again, with an empty Engine state, new synthetic certificates and the old key destroyed. Nothing is extended.
- The application is not deployed until this is accepted and implemented. The server shows static pages meanwhile.
- Changing the domain means: DNS and certificates; `infra` domain file and the Hub origins; new sessions, since cookies are host-only; a new issuer in every authorization; and removing the old installation from each Desktop and extension, then adding the new one.
- **Backups stay on the same server**, encrypted to a key that is not there (maintainer decision, 28/12/2026). Losing the whole server may lose them too: a risk accepted for this synthetic homologation only. An external and independent backup, with a proven restore, is required before production.
- **Transition to production on the same server.** Verified backup of the evidence; then a clean reinstallation of the operating system with the same provisioning scripts, which is preferred to cleaning, because it proves by construction that no laboratory component, key or trust remains. New database, volumes, credentials and keys, with the custody ADR-0024 requires; images from approved commits only; no credential, token or key reused, those of the homologation revoked; security review, load test, restore test and contingency plan; the maintainer's explicit authorization.

## Validation evidence

Required before acceptance of an implementation: a test per row of the capability table and per refusal of item 1; mutation of the mode checks; the composition started in CI (`homolog-images.yml`); an external check of the published ports and of an address outside the list.

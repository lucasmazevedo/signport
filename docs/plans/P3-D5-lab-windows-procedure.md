<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# D5-LAB: Windows procedure (draft, not executed)

Goal: one signature through the browser with synthetic data, evidence collected by scripts. A person does only what the product requires of a person: consent, the certificate choice and, if the key asks, its PIN.

## Pieces and whether they exist

| Piece | State |
|---|---|
| Synthetic acceptance host and its registration script | #135 |
| `signHash` relay in the extension | #132 |
| Hub signer pages and routes | on main |
| Lab provisioning: Hub, PostgreSQL and Engine on `https://localhost` in containers | **does not exist** |
| Lab certificates: a synthetic CA and signer, both with `OU=SIGNPORT-SYNTHETIC`; a TLS certificate for `localhost` | **does not exist** |
| Engine trust in the synthetic CA | to be confirmed |
| Collector of evidence (versions, SHAs, redacted logs, PDF validation result, digests) | **does not exist** |

The run cannot happen before the missing pieces do. They are the next implementation stage.

## Intended sequence

Scripted (`lab-up.ps1`): check SHA and clean tree; start the containers; create the synthetic certificates in the current user's store and the TLS trust for `localhost`; initialize the installation, keys, one account, one synthetic PDF and request; build and register the acceptance host pinned to the signer certificate; `trust add`; start the extension development server with `SIGNPORT_ACCEPTANCE_HOST=1`.

Person: approve the localhost origin in the extension; sign in; choose the certificate in the native window; approve the consent window; download the signed PDF.

Scripted (`lab-collect.ps1`): validate the downloaded PDF with the Engine; record states from the database, the redacted host log, versions and SHAs.

Scripted (`lab-down.ps1`): unregister the host, remove trust, certificates, TLS trust and containers. Adding and removing a root certificate asks the person to confirm in Windows; that prompt is not to be bypassed.

## Pass criteria

The PDF validates against the synthetic CA; the signature is by the pinned certificate; one authorization consumed once; the product host untouched; nothing real used.

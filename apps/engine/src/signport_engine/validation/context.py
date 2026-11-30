# SPDX-License-Identifier: AGPL-3.0-or-later
"""The single place that creates a pyhanko-certvalidator ``ValidationContext`` (E5a).

Invariants (each one is covered by a test and a mutation):
- ``trust_roots`` always comes from an explicit, non-empty ``TrustStore``. ``trust_roots=None``
  would silently fall back to the operating system's trust list, and ``extra_trust_roots``
  would add to it; neither is ever passed.
- ``revinfo_policy`` is always ``STRICT_REVOCATION``; the legacy ``revocation_mode`` argument
  (whose "hard-fail" means CHECK_IF_DECLARED) is never passed.
- Offline by default: ``allow_fetching=False`` and no fetchers. Online (E5c, current-time only):
  ``allow_fetching=True`` ONLY together with the guarded ``fetchers``, and ``moment=None``
  (certvalidator refuses a point-in-time validation with fetching). ``fetcher_backend`` is
  never passed, so certvalidator can never instantiate its default aiohttp backend, which
  follows redirects and reads without limits.
- ``crls`` and ``ocsps`` are always lists (possibly empty): with required revocation and both
  ``None`` the constructor raises instead of producing an "evidence unavailable" result.
- ``moment`` is always explicit and timezone-aware: the relevant instant, never the
  signer-declared signing time.
"""

import datetime as dt
from collections.abc import Sequence

from asn1crypto import crl as asn1_crl
from asn1crypto import ocsp as asn1_ocsp
from asn1crypto import x509 as asn1_x509
from pyhanko_certvalidator import ValidationContext

from signport_engine.network.fetchers import GuardedFetchers
from signport_engine.validation.policy import STRICT_REVOCATION, RevocationEvidence
from signport_engine.validation.trust import TrustStore


def build_validation_context(
    *,
    trust: TrustStore,
    evidence: RevocationEvidence,
    other_certs: Sequence[asn1_x509.Certificate],
    moment: dt.datetime,
    fetchers: GuardedFetchers | None = None,
) -> ValidationContext:
    if not isinstance(trust, TrustStore):  # pyright: ignore[reportUnnecessaryIsInstance]
        raise TypeError("an explicit TrustStore is required")
    if moment.tzinfo is None or moment.utcoffset() is None:
        raise ValueError("the validation instant must be timezone-aware")
    return ValidationContext(
        trust_roots=trust.roots(),
        other_certs=list(other_certs),
        crls=[asn1_crl.CertificateList.load(c) for c in evidence.crls],
        ocsps=[asn1_ocsp.OCSPResponse.load(o) for o in evidence.ocsps],
        moment=None if fetchers is not None else moment,
        allow_fetching=fetchers is not None,
        fetchers=fetchers.fetchers() if fetchers is not None else None,
        revinfo_policy=STRICT_REVOCATION,
    )

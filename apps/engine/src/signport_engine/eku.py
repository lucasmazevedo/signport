# SPDX-License-Identifier: AGPL-3.0-or-later
"""Document-signer Extended Key Usage (P1 E10.1, issue #32).

Roles are kept apart: this rule is for the certificate that signs a DOCUMENT (the generic E5
profile and the ICP-Brasil holder profile). CAs, the LPA signer (its own stricter rule in
``policies/icp_brasil/lpa.py``), OCSP responders and TSAs have their own checks and never use it.

- Absent EKU: no restriction (RFC 5280 §4.2.1.12).
- Present EKU: it limits the certificate to the purposes it lists, so it must list at least one
  purpose compatible with signing documents. Criticality does not change the purposes granted
  (critical extension processing is unchanged: unknown critical extensions stay with the PKIX
  library).
- Malformed or duplicated extensions are never presumed compatible.
"""

from cryptography import x509

# The same set the E7c normative evaluator approved for ICP-Brasil holders (E7C-REV-01):
# clientAuth [N] and emailProtection [N] (DOC-ICP-04 v8.3 Annex I §1 item 8.7), documentSigning
# [I] (RFC 9336) and anyExtendedKeyUsage [N] (RFC 5280 §4.2.1.12). serverAuth, codeSigning,
# timeStamping, OCSPSigning and any other purpose alone are incompatible.
DOCUMENT_SIGNER_PURPOSES = frozenset(
    {
        "1.3.6.1.5.5.7.3.2",  # id-kp-clientAuth
        "1.3.6.1.5.5.7.3.4",  # id-kp-emailProtection
        "1.3.6.1.5.5.7.3.36",  # id-kp-documentSigning (RFC 9336)
        "2.5.29.37.0",  # anyExtendedKeyUsage
    }
)


def document_signer_eku_compatible(
    cert: x509.Certificate, purposes: frozenset[str] = DOCUMENT_SIGNER_PURPOSES
) -> bool:
    try:
        eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    except x509.ExtensionNotFound:
        return True
    except (ValueError, x509.DuplicateExtension, x509.UnsupportedGeneralNameType):
        return False
    return bool({o.dotted_string for o in eku} & purposes)

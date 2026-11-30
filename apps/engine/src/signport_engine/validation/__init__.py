# SPDX-License-Identifier: AGPL-3.0-or-later
"""Signature and certificate validation (P1 E5).

E5a scope: offline foundation only. Explicit trust bundles, one ValidationContext factory,
strict revocation (CRL or OCSP required for the end entity and every intermediate), and a
complementary evidence classification that can only keep or downgrade the library's
verdict. No network access exists in this package.
"""

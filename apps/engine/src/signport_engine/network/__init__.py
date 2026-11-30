# SPDX-License-Identifier: AGPL-3.0-or-later
"""Egress for online revocation fetching (P1 E5c). The ONLY package allowed to open sockets.

Online fetching is disabled by default (``ENGINE_REVOCATION_FETCH=on`` enables it) and only
used for current-time validation. Fetchers obtain CRL/OCSP evidence; they never decide
validity: every item fetched goes through the same E5a authenticity, authorisation, scope,
date-coherence and revocation controls as supplied evidence.
"""

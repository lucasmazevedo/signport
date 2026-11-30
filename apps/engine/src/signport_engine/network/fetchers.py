# SPDX-License-Identifier: AGPL-3.0-or-later
"""pyhanko-certvalidator fetchers built on the guarded client (E5c).

They replace certvalidator's default aiohttp fetchers, which follow redirects and read
responses without a size limit. OCSP requests and responses are built and checked (CertID,
nonce) by certvalidator's own public helpers. AIA issuer fetching is refused: intermediates
must come from the CMS or the request (D12). Fetched items are only evidence: their
authenticity and meaning are decided later by certvalidator and the E5a classification.
"""

from collections.abc import AsyncGenerator, Iterable
from typing import Any

from asn1crypto import crl, ocsp, x509
from pyhanko_certvalidator.authority import Authority
from pyhanko_certvalidator.errors import CRLFetchError, OCSPFetchError, OCSPValidationError
from pyhanko_certvalidator.fetchers.api import CertificateFetcher, CRLFetcher, Fetchers, OCSPFetcher
from pyhanko_certvalidator.fetchers.common_utils import (
    enumerate_delivery_point_urls,
    format_ocsp_request,
    process_ocsp_response_data,
)

from signport_engine.network.client import FetchFailed, GuardedHttpClient

MAX_URLS_PER_CERTIFICATE = 8


def _key(cert: Any) -> bytes:
    return bytes(cert.sha256)


class GuardedCRLFetcher(CRLFetcher):
    def __init__(self, client: GuardedHttpClient) -> None:
        self._client = client
        self._by_url: dict[str, crl.CertificateList] = {}
        self._by_cert: dict[bytes, list[crl.CertificateList]] = {}

    async def fetch(self, cert: Any, *, use_deltas: Any = None) -> Iterable[crl.CertificateList]:
        urls: list[str] = []
        for point in cert.crl_distribution_points or []:
            urls.extend(enumerate_delivery_point_urls(point))
        results: list[crl.CertificateList] = []
        for url in urls[:MAX_URLS_PER_CERTIFICATE]:  # delta CRLs are never fetched
            if url not in self._by_url:
                try:
                    data = await self._client.fetch(
                        url, max_bytes=self._client.limits.max_crl_bytes, accept="application/pkix-crl"
                    )
                    parsed = crl.CertificateList.load(data, strict=True)
                    _ = parsed.native  # full parse now: malformed data is never handed on
                except (FetchFailed, ValueError):
                    continue
                self._by_url[url] = parsed
            results.append(self._by_url[url])
        self._by_cert[_key(cert)] = results
        if not results:
            raise CRLFetchError("no CRL could be obtained")
        return results

    def fetched_crls(self) -> Iterable[crl.CertificateList]:
        return list(self._by_url.values())

    def fetched_crls_for_cert(self, cert: Any) -> Iterable[crl.CertificateList]:
        return self._by_cert[_key(cert)]  # KeyError when never fetched (API contract)


class GuardedOCSPFetcher(OCSPFetcher):
    def __init__(self, client: GuardedHttpClient) -> None:
        self._client = client
        self._responses: list[ocsp.OCSPResponse] = []
        self._by_cert: dict[bytes, list[ocsp.OCSPResponse]] = {}

    async def fetch(self, cert: Any, authority: Authority) -> ocsp.OCSPResponse:
        for url in list(cert.ocsp_urls)[:MAX_URLS_PER_CERTIFICATE]:
            request = format_ocsp_request(cert, authority, certid_hash_algo="sha1", request_nonces=True)
            try:
                data = await self._client.fetch(
                    url,
                    method="POST",
                    body=request.dump(),
                    content_type="application/ocsp-request",
                    accept="application/ocsp-response",
                    max_bytes=self._client.limits.max_ocsp_bytes,
                )
                response = process_ocsp_response_data(data, ocsp_request=request, ocsp_url=url)
                _ = response.native
            except (FetchFailed, OCSPFetchError, OCSPValidationError, ValueError):
                continue
            self._responses.append(response)
            self._by_cert.setdefault(_key(cert), []).append(response)
            return response
        raise OCSPFetchError("no OCSP response could be obtained")

    def fetched_responses(self) -> Iterable[ocsp.OCSPResponse]:
        return list(self._responses)

    def fetched_responses_for_cert(self, cert: Any) -> Iterable[ocsp.OCSPResponse]:
        return list(self._by_cert.get(_key(cert), []))


class RefusingCertificateFetcher(CertificateFetcher):
    """AIA (caIssuers) fetching is disabled (D12): nothing is ever requested."""

    async def fetch_cert_issuers(self, cert: Any) -> AsyncGenerator[x509.Certificate]:  # type: ignore[override]
        return
        yield  # pragma: no cover - makes this an (empty) async generator

    async def fetch_crl_issuers(self, certificate_list: Any) -> AsyncGenerator[x509.Certificate]:  # type: ignore[override]
        return
        yield  # pragma: no cover

    def fetched_certs(self) -> Iterable[x509.Certificate]:
        return []


class GuardedFetchers:
    """The fetchers of ONE validation, sharing one guarded client (and its budget)."""

    def __init__(self, client: GuardedHttpClient) -> None:
        self.client = client
        self.crl = GuardedCRLFetcher(client)
        self.ocsp = GuardedOCSPFetcher(client)
        self.certificates = RefusingCertificateFetcher()

    def fetchers(self) -> Fetchers:
        return Fetchers(ocsp_fetcher=self.ocsp, crl_fetcher=self.crl, cert_fetcher=self.certificates)

    async def collect_crls(self, certificates: Iterable[x509.Certificate]) -> None:
        """Fetch the CRLs every certificate on the path declares, even when certvalidator stopped
        at an OCSP "good" and never asked for them (spike S1): the definitive pass must see a
        published permanent revocation. Same fetcher, URL cache and budget; a source that cannot
        be obtained simply stays missing."""
        for cert in certificates:
            if not cert.crl_distribution_points:
                continue
            try:
                await self.crl.fetch(cert)
            except CRLFetchError:
                continue

    def fetched_evidence(self) -> tuple[tuple[bytes, ...], tuple[bytes, ...]]:
        """Everything fetched so far, as DER: it is classified like supplied evidence (E5a)."""
        return (
            tuple(c.dump() for c in self.crl.fetched_crls()),
            tuple(r.dump() for r in self.ocsp.fetched_responses()),
        )

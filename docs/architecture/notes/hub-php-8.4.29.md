<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# Hub runtime: PHP 8.4.28 to 8.4.29

8.4.29 (17/12/2026) is the newest release of the 8.4 series and a security release ([php.net](https://www.php.net/releases/8_4_29.php), [NEWS](https://github.com/php/php-src/blob/php-8.4.29/NEWS), php-src security advisories). It fixes fifteen CVEs; every one also affects 8.4.28.

| CVE | Severity | Component | Reach in the Hub |
|---|---|---|---|
| CVE-2026-151113, CVE-2026-150630 | critical | Apache module | not used: the runtime is `php:cli`, and PHP-FPM in the proposed homologation |
| CVE-2026-128988 | critical | shell escaping with legacy charsets | the Hub's own code calls no shell; UTF-8 only |
| CVE-2026-150691 | critical | OPcache JIT, process killed while compiling | the JIT is off by default and is not enabled |
| CVE-2026-151070 | critical | MySQL escaping with gb18030 | PostgreSQL only; `mysqlnd` is compiled in and not used |
| CVE-2024-8928 | high | temporary files of aborted requests fill the disk | **possible**; `file_uploads` is off, which reduces it |
| CVE-2026-150739 | high | `DateTimeZone::getTransitions()` without a bound | possible through a library; no call in the Hub |
| CVE-2026-150185 | high | shell escaping on ZTS builds | not a ZTS build |
| CVE-2026-150728 | medium | file session handler, strict mode | the Hub keeps sessions in the database |
| CVE-2026-150690 | medium | OPcache shared cache | **possible** under PHP-FPM |
| CVE-2026-150387 | medium | PHP-FPM sample status page | the page is not served |
| CVE-2026-151055, CVE-2026-151056 | medium | SOAP | extension absent |
| CVE-2026-151112 | medium | PDO Firebird | extension absent |
| CVE-2026-151083 | medium | mysqlnd | not used |

"Reach" is a reading of the configuration and of `apps/hub/app`, not a proof. The update does not depend on it.

## What changes

- Base image `php:8.4.29-cli-trixie`, `linux/amd64` manifest `sha256:e885d0e36ecaf21b79f6bcc00f24e1e4015f4822085b0bf837a590247d455a4d`. The limited acceptance M-A06 of the plan covered the previous digest only; this one has its own, below.
- Debian snapshot `20261220T000000Z`, later than the base image. `libpq5`, `libicu76`, `unzip` and the build packages keep their versions.
- From the base image: OpenSSL 3.5.9 to 3.5.10 and glibc `deb13u5` to `deb13u6`, with `libzstd1`, `login.defs`, `passwd` and `linux-libc-dev`; the transitional package `pkg-config` is gone (`pkgconf` stays). The inventory was read from the layers of the published image, each checked by digest, and CI compares it with the built one.
- No Composer or npm dependency changes; the platform requirement stays `8.4`.

## Risk acceptance M-A06 for this digest

Given by the maintainer on 29/12/2026.

| | |
|---|---|
| Risk | the image has no publisher signature: the digest proves which content is used, not who published it |
| Image | `php:8.4.29-cli-trixie`, `linux/amd64` manifest `sha256:e885d0e36ecaf21b79f6bcc00f24e1e4015f4822085b0bf837a590247d455a4d` |
| Origin | Docker Official Images, `docker.io/library/php`; the tag resolved to this manifest on 29/12/2026. The image names its source as `docker-library/php`, commit `2e2631b4be576f69de4b390f3d168a06580231cc`, `8.4/trixie/cli`, built on 19/12/2026: that is the publisher's own statement, not a signature |
| Why | security release with fifteen CVEs, five of them critical; staying on 8.4.28 keeps them open. No publisher signature was found in the registry for either |
| What limits it | pinned by digest, full package inventory compared in CI, OpenSSL and PHP versions checked, scan with nothing suppressed |
| Scope | development and CI only |
| Not covered | homologation, production, any other digest and later versions |

The images of the remote homologation do not use this digest. Their base is another one of the same publisher, `php:8.4-fpm-trixie`, also unsigned, and so are their other base images (`infrastructure/homolog/bases.env`). That needs its own decision before a deployment; this record does not give it.

## Known and not fixed here

Debian trixie has no fix yet for the critical findings in `perl`, and marks those of `libxml2` and `curl` as not to be fixed in this release. `hub-runtime-scan.yml` prints them on every run and fails when a critical one has a fix.

The run of 29/12/2026 (52493999390) shows 25 critical findings, none with a fix in Debian trixie. They are eleven CVEs, repeated for each package of the same source. That there is no fix is not a reason to call a risk low: what follows is whether the condition of the defect exists here, read from the configuration and the code.

| CVE | Package | Findings | Condition of the defect | In the Hub | It would matter if |
|---|---|---|---|---|---|
| CVE-2026-151128 | perl | 4 | a Perl script that takes a module name from outside | no service runs Perl | a Perl script is added |
| CVE-2026-151129 | perl | 4 | the same | the same | the same |
| CVE-2026-6653 | libxml2 | 1 | XML from outside | the Hub reads none | the Hub reads XML |
| CVE-2026-10536 | curl | 2 | `CURLOPT_STREAM_DEPENDS` | not used | a new HTTP destination |
| CVE-2026-11856 | curl | 2 | Digest with two origins | one destination, no Digest | a new HTTP destination |
| CVE-2026-18924 | curl | 2 | HTTP/2 push | not used | a new HTTP destination |
| CVE-2026-19931 | curl | 2 | Negotiate | not used | a new HTTP destination |
| CVE-2026-86414 | curl | 2 | a proxy | none | a proxy is used |
| CVE-2026-9079 | curl | 2 | proxy credentials kept after being cleared, for later transfers | no proxy; a new connection for each call | a proxy is used |
| CVE-2026-8926 | curl | 2 | `.netrc` together with a user in the URL | neither | a new HTTP destination |
| CVE-2026-92388 | curl | 2 | FTP | not used | a new HTTP destination |

The only HTTP client of the Hub speaks to the Engine (`EngineTransport`).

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

- Base image `php:8.4.29-cli-trixie`, `linux/amd64` manifest `sha256:e885d0e36ecaf21b79f6bcc00f24e1e4015f4822085b0bf837a590247d455a4d`. The limited acceptance M-A06 of the plan covered the previous digest only, so this one needs the maintainer's: development and pre-alpha CI, no publisher signature.
- Debian snapshot `20261220T000000Z`, later than the base image. `libpq5`, `libicu76`, `unzip` and the build packages keep their versions.
- From the base image: OpenSSL 3.5.9 to 3.5.10 and glibc `deb13u5` to `deb13u6`, with `libzstd1`, `login.defs`, `passwd` and `linux-libc-dev`; the transitional package `pkg-config` is gone (`pkgconf` stays). The inventory was read from the layers of the published image, each checked by digest, and CI compares it with the built one.
- No Composer or npm dependency changes; the platform requirement stays `8.4`.

## Known and not fixed here

Debian has no fix yet for critical findings in `perl` and `libxml2`, and marks those of `curl` as not to be fixed in this release. `hub-runtime-scan.yml` prints them on every run and fails when a critical one has a fix.

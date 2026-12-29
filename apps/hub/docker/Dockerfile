# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
#
# Reviewed derived PHP runtime for the SignPort Hub (P1.5 stage A1, S-7b).
# Base: the approved linux/amd64 platform manifest (plan §29.7, M-A06 limited
# acceptance: development and pre-alpha CI only). No tags. The 8.4.29 digest is
# pending that acceptance: docs/architecture/notes/hub-php-8.4.29.md.
# Debian inputs: snapshot.debian.org at a fixed timestamp with exact versions.
# Release signatures are verified by apt with the base image's Debian archive
# keyring. Check-Valid-Until is disabled for these two snapshot sources only,
# because a historical snapshot expires by construction; the signature check
# and the version pins stay in force.
# The build context is empty on purpose: nothing from the repository enters it.

# php:8.4.29-cli-trixie
FROM php@sha256:e885d0e36ecaf21b79f6bcc00f24e1e4015f4822085b0bf837a590247d455a4d AS base
ARG DEBIAN_SNAPSHOT=20261220T000000Z
RUN printf 'Types: deb\nURIs: https://snapshot.debian.org/archive/debian/%s\nSuites: trixie trixie-updates\nComponents: main\nSigned-By: /usr/share/keyrings/debian-archive-keyring.pgp\nCheck-Valid-Until: no\n\nTypes: deb\nURIs: https://snapshot.debian.org/archive/debian-security/%s\nSuites: trixie-security\nComponents: main\nSigned-By: /usr/share/keyrings/debian-archive-keyring.pgp\nCheck-Valid-Until: no\n' "$DEBIAN_SNAPSHOT" "$DEBIAN_SNAPSHOT" > /etc/apt/sources.list.d/debian.sources

FROM base AS build
RUN apt-get update \
 && apt-get install -y --no-install-recommends libpq-dev=17.12-0+deb13u1 libicu-dev=76.1-4 \
 && docker-php-ext-install -j"$(nproc)" pdo_pgsql intl

FROM base
RUN apt-get update \
 && apt-get install -y --no-install-recommends libpq5=17.12-0+deb13u1 libicu76=76.1-4 unzip=6.0-29+deb13u1 \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build /usr/local/lib/php/extensions/ /usr/local/lib/php/extensions/
COPY --from=build /usr/local/etc/php/conf.d/docker-php-ext-pdo_pgsql.ini /usr/local/etc/php/conf.d/docker-php-ext-intl.ini /usr/local/etc/php/conf.d/
RUN printf 'serialize_precision=-1\nexpose_php=Off\npost_max_size=128K\nfile_uploads=Off\ndisplay_errors=Off\ndisplay_startup_errors=Off\nhtml_errors=Off\nlog_errors=On\n' > /usr/local/etc/php/conf.d/zz-signport.ini

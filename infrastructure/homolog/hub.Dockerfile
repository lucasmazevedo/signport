# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
# Hub images of the remote homologation: targets "hub" (PHP-FPM, also the worker) and "web" (static files and FastCGI).
# Context: `git archive` of one commit. Named context "composer": the phar authenticated by tools/ci/verify-composer.sh.
ARG PHP_FPM_BASE
ARG NODE_BASE
ARG NGINX_BASE

# npm and Yarn come inside the published image, are not used here and have open findings with a fix. They leave before
# anything is installed, and the files are copied flat, so that no layer keeps them. check-images.sh scans this stage.
FROM ${NODE_BASE} AS published-node
RUN rm -rf /usr/local/lib/node_modules/npm /usr/local/bin/npm /usr/local/bin/npx /opt/yarn-v* /usr/local/bin/yarn /usr/local/bin/yarnpkg
FROM scratch AS toolchain
COPY --from=published-node / /
ENV PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

FROM toolchain AS front
WORKDIR /app
COPY apps/hub apps/hub
COPY packages packages
COPY LICENSES LICENSES
# Corepack can start the program before its check of the registry's signature ends. With the SHA-512 it compares first, and
# the project then uses this same copy. Another version in package.json changes this line too, or the build stops.
ARG PNPM=pnpm@12.4.2+sha512.08adc6613180275c7c9edada39dcf08c9c61ad4e7eaf330a4f3461f102b0f907423454d117f98e72d47fef0616070644d7bffc973a6a57f5090a6d7c368b07c9
RUN cd apps/hub && test "$(node -p 'require("./package.json").packageManager')" = "${PNPM%%+*}" \
 && corepack enable && corepack install -g "$PNPM" && pnpm install --frozen-lockfile && pnpm run build

FROM ${PHP_FPM_BASE} AS runtime
# The snapshot fixes every Debian version (see apps/hub/docker/Dockerfile for the signature and expiry reasoning).
# The same date as there, because the base images are of the same PHP.
ARG DEBIAN_SNAPSHOT=20261220T000000Z
RUN printf 'Types: deb\nURIs: https://snapshot.debian.org/archive/debian/%s\nSuites: trixie trixie-updates\nComponents: main\nSigned-By: /usr/share/keyrings/debian-archive-keyring.pgp\nCheck-Valid-Until: no\n\nTypes: deb\nURIs: https://snapshot.debian.org/archive/debian-security/%s\nSuites: trixie-security\nComponents: main\nSigned-By: /usr/share/keyrings/debian-archive-keyring.pgp\nCheck-Valid-Until: no\n' "$DEBIAN_SNAPSHOT" "$DEBIAN_SNAPSHOT" > /etc/apt/sources.list.d/debian.sources \
 && apt-get update \
 && apt-get install -y --no-install-recommends libpq5 libicu76 libpq-dev libicu-dev \
 && docker-php-ext-install -j"$(nproc)" pdo_pgsql intl \
 && apt-mark manual libpq5 libicu76 \
 && apt-get purge -y --auto-remove libpq-dev libicu-dev curl libc6-dev $PHPIZE_DEPS \
 && rm -rf /var/lib/apt/lists/* \
 && ! command -v gcc && ! command -v make && ! command -v curl \
 && test -z "$(dpkg-query -W -f='${Package}\n' | grep -e '-dev$')" \
 && php -r 'foreach (["pdo_pgsql", "intl", "curl", "openssl", "mbstring"] as $name) { if (! extension_loaded($name)) { exit(1); } }' \
 && php-fpm -t
# The same settings as the reviewed Hub runtime.
RUN printf 'serialize_precision=-1\nexpose_php=Off\npost_max_size=128K\nfile_uploads=Off\ndisplay_errors=Off\ndisplay_startup_errors=Off\nhtml_errors=Off\nlog_errors=On\n' > /usr/local/etc/php/conf.d/zz-signport.ini
# FastCGI has no authentication: whoever reaches it runs PHP as the Hub. A Unix socket shared with "web" only, no port.
RUN printf '[www]\nlisten = /run/signport-fpm/hub.sock\nlisten.mode = 0666\npm = dynamic\npm.max_children = 12\npm.start_servers = 3\npm.min_spare_servers = 2\npm.max_spare_servers = 4\npm.max_requests = 500\nrequest_terminate_timeout = 150s\n' > /usr/local/etc/php-fpm.d/zzz-signport.conf \
 && install -d -o www-data -g www-data -m 755 /run/signport-fpm

FROM runtime AS dependencies
RUN apt-get update && apt-get install -y --no-install-recommends unzip && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY apps/hub apps/hub
COPY packages packages
COPY LICENSES LICENSES
COPY --from=composer composer.phar /opt/composer/composer.phar
# The whole tree was verified against the reviewed manifests; only then the development packages leave it.
RUN cd apps/hub && COMPOSER_ALLOW_SUPERUSER=1 COMPOSER_PHAR=/opt/composer/composer.phar sh tools/install-dependencies.sh \
 && COMPOSER_ALLOW_SUPERUSER=1 php /opt/composer/composer.phar install --no-dev --no-interaction --no-plugins --no-scripts \
 && test ! -e vendor/phpstan && test ! -e vendor/pestphp \
 && rm -rf tests docker

FROM runtime AS hub
COPY --from=dependencies /app /app
COPY --from=front /app/apps/hub/public/build /app/apps/hub/public/build
COPY infrastructure/homolog/init-hub.sh /usr/local/bin/signport-init
WORKDIR /app/apps/hub
RUN chown -R www-data:www-data storage bootstrap/cache \
 && install -d -o www-data -g www-data -m 750 /signport /signport/storage /signport/signed
USER www-data

FROM ${NGINX_BASE} AS web
# Fixed by Alpine after this base image was built: CVE-2026-4738 (zlib) and five of BusyBox. Remove when a newer base has
# them. curl is not used here and has open findings.
RUN apk add --no-cache zlib=1.4-r0 busybox=1.37.0-r35 busybox-binsh=1.37.0-r35 ssl_client=1.37.0-r35 && apk del --no-cache curl && ! command -v curl
COPY infrastructure/homolog/web.conf /etc/nginx/conf.d/default.conf
COPY infrastructure/homolog/web-php.conf /etc/nginx/signport-php.conf
COPY --from=front /app/apps/hub/public /app/apps/hub/public

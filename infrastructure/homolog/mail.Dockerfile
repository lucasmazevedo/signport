# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
# Mailpit alone. The published image brings Alpine and BusyBox, which it does not use and which have open findings; the
# program is one static file, so nothing else is needed.
ARG MAIL_BASE
FROM ${MAIL_BASE} AS published
FROM scratch
COPY --from=published /mailpit /mailpit
USER 65534:65534
ENTRYPOINT ["/mailpit"]
HEALTHCHECK --interval=15s --start-period=10s --start-interval=1s CMD ["/mailpit", "readyz"]

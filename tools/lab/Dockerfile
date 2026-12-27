# SPDX-License-Identifier: AGPL-3.0-or-later
# D5-LAB only: the reviewed Hub runtime (apps/hub/docker, built first by lab.ps1) plus what the verified Composer
# download needs. Never used by CI or by an installation.
FROM signport-hub-base
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates python3 git \
 && rm -rf /var/lib/apt/lists/*

# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
# Synthetic homologation only: the Engine behind the test launcher and the laboratory PKI. Never a production image.
ARG PYTHON_BASE
FROM ${PYTHON_BASE}
ENV UV_PROJECT_ENVIRONMENT=/venv SIGNPORT_ENGINE_ROOT=/src/apps/engine PYTHONDONTWRITEBYTECODE=1
RUN pip install -q --no-cache-dir --root-user-action=ignore uv==0.13.10
COPY apps/engine /src/apps/engine
COPY apps/hub/tests/Support/engine_server.py /src/apps/hub/tests/Support/engine_server.py
# The Engine reads its contracts from here.
COPY packages/protocol /src/packages/protocol
COPY tools/lab/lab_pki.py /src/tools/lab/lab_pki.py
WORKDIR /src/apps/engine
# pytest stays: the test launcher imports it. What only checks code does not, nor the installer itself. The shell
# remembers where a command it ran was, hence `hash -r` before asking again.
RUN uv sync --locked --no-cache -q \
 && uv pip uninstall -q --python /venv/bin/python ruff pyright nodeenv hypothesis \
 && pip uninstall -y -q --root-user-action=ignore uv && hash -r && ! command -v uv \
 && install -d -o 33 -g 33 -m 750 /signport /signport/engine-state /signport/storage
USER 33:33

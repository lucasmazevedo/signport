<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

// The public REST API (ADR-0020, MD-02) is served from its own origin under /api/v1. MVP-3 fills this file; until then
// it registers nothing, and the P1.5 identity routes stay in routes/api.php on the issuer origin.

<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

// A1 declares no endpoint: instance metadata and JWKS need the installation identity (A2a), and the
// authorization routes arrive with their implementations (A5, A6a). Unknown routes answer 404 NOT_FOUND.
// Authorization routes must carry the 'signport.gate:<action>' middleware.

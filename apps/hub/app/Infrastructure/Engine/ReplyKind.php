<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Infrastructure\Engine;

/**
 * What an HTTP response from the Engine is, before any domain meaning is given to it. A4b decides what each kind means
 * for a state-changing operation; the client only classifies.
 */
enum ReplyKind: string
{
    /** The declared success status with a body that passed strict parsing and the canonical schema. */
    case Success = 'success';

    /** A status declared for this operation as an error, with a valid HttpError that echoes the correlation id. */
    case Rejected = 'rejected';

    /** Readiness only: 503 with a valid "not ready" document. */
    case NotReady = 'not_ready';

    /** A declared status whose body is not valid: not JSON, duplicate members, wrong media type or schema failure. */
    case Invalid = 'invalid';

    /** A status the contract does not declare for this operation (for createPreparation, including a 200). */
    case Undeclared = 'undeclared';
}

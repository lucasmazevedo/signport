<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Infrastructure\Cryptography\Jws;

/** Why a token was refused. For audit and tests only: every case answers the same 401 AUTHORIZATION_INVALID. */
enum JwsRejection: string
{
    case CompactForm = 'compact form';
    case Base64Url = 'base64url';
    case HeaderDecode = 'header decode';
    case HeaderSchema = 'header schema';
    case SignatureEncoding = 'signature encoding';
    case UnknownKey = 'unknown kid';
    case Signature = 'signature';
    case PayloadJson = 'payload json';
    case ClaimsSchema = 'claims schema';
    /** Claims of the right shape that break a rule no schema expresses. */
    case Semantics = 'claim semantics';
}

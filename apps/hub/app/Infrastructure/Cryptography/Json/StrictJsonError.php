<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Infrastructure\Cryptography\Json;

enum StrictJsonError: string
{
    case TooLarge = 'input too large';
    case ByteOrderMark = 'byte order mark';
    case Encoding = 'malformed UTF-8';
    case Syntax = 'syntax error';
    case ControlCharacter = 'unescaped control character';
    case Surrogate = 'unpaired surrogate';
    case DuplicateMember = 'duplicate member name';
    case TooDeep = 'nesting too deep';
    case NonFinite = 'number is not finite';
    case NotAPlainInteger = 'number is not a plain safe integer';
}

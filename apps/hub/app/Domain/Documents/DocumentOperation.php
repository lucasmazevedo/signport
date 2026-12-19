<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Documents;

/** What a caller asks of the document services; an application policy decides each one separately. */
enum DocumentOperation: string
{
    /** A new document with its first version. */
    case Create = 'create';
    /** A new version of an existing document. */
    case AddVersion = 'add_version';
    /** Reading a document, its versions or the bytes of a version. */
    case Read = 'read';
}

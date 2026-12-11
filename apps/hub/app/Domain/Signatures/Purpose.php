<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Signatures;

/** The controlled purposes. The manifest shows the label; no free text reaches it (plan §18.2.1). */
enum Purpose: string
{
    case DocumentSignature = 'document_signature';
    case ReportSignature = 'report_signature';

    public function label(): string
    {
        return match ($this) {
            self::DocumentSignature => 'Assinatura de documento',
            self::ReportSignature => 'Assinatura de laudo',
        };
    }
}

<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Infrastructure\Mail;

use App\Domain\Signatures\InvitationDelivery;
use App\Domain\Signatures\SentRequests;
use App\Infrastructure\Outbox\OutboxHandler;
use Illuminate\Contracts\Mail\Mailer;
use Illuminate\Mail\Message;
use InvalidArgumentException;

/**
 * Sends the invitation of the App. The link is made now, so no table holds it; a repeated delivery makes a new one and
 * ends the earlier one. The message names no document and no person: it may reach the wrong mailbox.
 */
final readonly class InvitationMailHandler implements OutboxHandler
{
    public function __construct(private InvitationDelivery $invitations, private Mailer $mailer) {}

    public function kinds(): array
    {
        return [SentRequests::MAIL_INVITATION];
    }

    public function handle(string $kind, array $payload): void
    {
        $tenantId = $payload['tenant_id'] ?? null;
        $requestId = $payload['request_id'] ?? null;
        if (! is_string($tenantId) || ! is_string($requestId)) {
            throw new InvalidArgumentException('no request in the event');
        }
        $delivery = $this->invitations->deliver($tenantId, $requestId);
        if ($delivery === null) {
            return;
        }
        $body = "Olá.\n\nVocê recebeu um pedido de assinatura no SignPort.\n\n{$delivery['url']}\n\n"
            ."Entre ou crie uma conta com este e-mail para ver o pedido. O link vale até o prazo do pedido; um novo envio substitui este. Se você não esperava esta mensagem, ignore.\n\nAmbiente de desenvolvimento do SignPort.\n";
        $address = $delivery['email'];
        $this->mailer->raw($body, static function (Message $message) use ($address): void {
            $message->to($address)->subject('Pedido de assinatura no SignPort');
        });
    }
}

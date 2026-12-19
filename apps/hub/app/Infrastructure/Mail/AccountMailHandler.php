<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Infrastructure\Mail;

use App\Domain\Accounts\AccountService;
use App\Domain\Accounts\AccountTokens;
use App\Infrastructure\Database\Row;
use App\Infrastructure\Outbox\OutboxHandler;
use Illuminate\Contracts\Mail\Mailer;
use Illuminate\Database\Connection;
use Illuminate\Mail\Message;
use InvalidArgumentException;

/**
 * Sends the verification and the reset e-mail. The token is made here, when the message is sent, so the outbox row and
 * the database never hold it; a repeated delivery makes a new token and ends the earlier one.
 */
final readonly class AccountMailHandler implements OutboxHandler
{
    public function __construct(
        private Connection $database,
        private AccountTokens $tokens,
        private Mailer $mailer,
        private string $appOrigin,
        private int $verificationTtl,
        private int $resetTtl,
    ) {}

    public function kinds(): array
    {
        return [AccountService::MAIL_VERIFY, AccountService::MAIL_RESET];
    }

    public function handle(string $kind, array $payload): void
    {
        $userId = $payload['user_id'] ?? null;
        if (! is_string($userId)) {
            throw new InvalidArgumentException('no user in the event');
        }
        $verification = $kind === AccountService::MAIL_VERIFY;
        $row = $this->database->selectOne(
            'SELECT email, display_name, status FROM users WHERE id = ?',
            [$userId],
        );
        if ($row === null) {
            return;
        }
        $user = Row::of($row);
        // Nothing to send when the account is no longer in the state the event was for.
        if ($user->string('status') !== ($verification ? 'pending' : 'active')) {
            return;
        }
        $token = $this->tokens->issue($userId, $verification ? AccountTokens::VERIFICATION : AccountTokens::RESET, $verification ? $this->verificationTtl : $this->resetTtl);
        $path = $verification ? '/verificar-email' : '/redefinir-senha';
        $link = $this->appOrigin.$path.'?token='.$token;
        $subject = $verification ? 'Confirme seu e-mail no SignPort' : 'Redefinição de senha no SignPort';
        $lead = $verification ? 'Confirme seu e-mail para ativar a conta.' : 'Recebemos um pedido para redefinir sua senha.';
        $hours = (int) round(($verification ? $this->verificationTtl : $this->resetTtl) / 3600);
        $body = "Olá, {$user->string('display_name')}.\n\n$lead\n\n$link\n\nO link vale por $hours hora(s) e só pode ser usado uma vez. Se você não pediu isso, ignore esta mensagem.\n\nAmbiente de desenvolvimento do SignPort.\n";
        $address = $user->string('email');
        $this->mailer->raw($body, static function (Message $message) use ($address, $subject): void {
            $message->to($address)->subject($subject);
        });
    }
}

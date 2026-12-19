<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Console\Commands\Accounts;

use App\Domain\Accounts\AccountInvalid;
use App\Domain\Accounts\AccountService;
use Illuminate\Console\Command;
use Illuminate\Database\UniqueConstraintViolationException;

/** Creates a verified user with a personal workspace: the first user of an installation, or a demonstration account. */
final class CreateAccount extends Command
{
    protected $signature = 'signport:account:create {email : the address of the user} {--name= : the display name}';

    protected $description = 'Create a verified user and its personal workspace (the password is asked for, never passed as an argument).';

    public function handle(AccountService $accounts): int
    {
        $password = $this->secret('Senha (pelo menos 12 caracteres)');
        if (! is_string($password) || $password !== $this->secret('Repita a senha')) {
            $this->error('As senhas não conferem.');

            return self::FAILURE;
        }
        try {
            $id = $accounts->createVerified((string) ($this->option('name') ?: 'Usuário de desenvolvimento'), (string) $this->argument('email'), $password);
        } catch (AccountInvalid $invalid) {
            $this->error(implode(' ', $invalid->errors));

            return self::FAILURE;
        } catch (UniqueConstraintViolationException) {
            $this->error('Já existe um usuário com este e-mail.');

            return self::FAILURE;
        }
        $this->line("user created: $id");

        return self::SUCCESS;
    }
}

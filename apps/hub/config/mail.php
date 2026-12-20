<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

// Outgoing e-mail for accounts only, sent by the outbox worker. In development it goes to a local capture
// (Mailpit: SMTP 127.0.0.1:1025); nothing here is a credential.
return [
    'default' => env('MAIL_MAILER', 'smtp'),
    'mailers' => [
        'smtp' => [
            'transport' => 'smtp',
            'scheme' => env('MAIL_SCHEME'),
            'host' => env('MAIL_HOST', '127.0.0.1'),
            'port' => (int) env('MAIL_PORT', 1025),
            'username' => env('MAIL_USERNAME'),
            'password' => env('MAIL_PASSWORD'),
            'timeout' => 10,
        ],
        'array' => ['transport' => 'array'],
        'log' => ['transport' => 'log', 'channel' => null],
    ],
    'from' => [
        'address' => env('MAIL_FROM_ADDRESS', 'no-reply@signport.test'),
        'name' => env('MAIL_FROM_NAME', 'SignPort'),
    ],
];

<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace Tests\Support;

use App\Domain\LocalAuthorization\ConsumeAuthorization;
use App\Domain\LocalAuthorization\ConsumeRefused;
use App\Domain\LocalAuthorization\ConsumeRequest;
use App\Domain\LocalAuthorization\IssueAuthorization;
use App\Infrastructure\Engine\MonotonicDeadline;
use RuntimeException;

/** An issued authorization as the native host holds it: the token and the values it echoes. */
final class Consumption
{
    private function __construct(
        public readonly string $attempt,
        public readonly string $authorization,
        public readonly string $jws,
    ) {}

    public static function issued(Domain $domain, ?string $clientKey = null): self
    {
        $attempt = Issuance::consented($domain);
        $body = json_decode(app(IssueAuthorization::class)->issue($domain->user, $attempt, $clientKey), true, 512, JSON_THROW_ON_ERROR);

        return new self($attempt, $body['authorization_id'], $body['jws']);
    }

    /** The same authorization under another token. */
    public function with(string $jws): self
    {
        return new self($this->attempt, $this->authorization, $jws);
    }

    /** @return array<string, mixed> */
    public function claims(): array
    {
        return json_decode((string) base64_decode(strtr(explode('.', $this->jws)[1], '-_', '+/'), true), true, 512, JSON_THROW_ON_ERROR);
    }

    /** @return array{authorization: string, attempt_id: string, certificate_sha256: string, signed_attributes_digest_b64: string} */
    public function body(): array
    {
        $claims = $this->claims();

        return ['authorization' => $this->jws, 'attempt_id' => $claims['attempt_id'], 'certificate_sha256' => $claims['certificate_sha256'],
            'signed_attributes_digest_b64' => $claims['signed_attributes_digest_b64']];
    }

    /** @param array<string, string> $override */
    public function request(array $override = []): ConsumeRequest
    {
        $body = [...$this->body(), ...$override];

        return new ConsumeRequest($body['authorization'], $body['attempt_id'], $body['certificate_sha256'],
            $body['signed_attributes_digest_b64'], '192.0.2.0/24');
    }

    /** @param array<string, string> $override */
    public function consume(array $override = [], float $seconds = 8): string
    {
        return app(ConsumeAuthorization::class)->consume($this->request($override), new MonotonicDeadline($seconds));
    }

    /** @param array<string, string> $override */
    public function refusal(array $override = []): ConsumeRefused
    {
        try {
            $this->consume($override);
        } catch (ConsumeRefused $refused) {
            return $refused;
        }
        throw new RuntimeException('consumption was not refused');
    }

    /** The other valid ECDSA signature of the same signing input: (r, n − s). */
    public static function mirrored(string $jws): string
    {
        [$header, $payload, $signature] = explode('.', $jws);
        $bytes = (string) base64_decode(strtr($signature, '-_', '+/'), true);
        $order = (string) hex2bin('ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551');
        $s = substr($bytes, 32);
        $difference = '';
        $borrow = 0;
        for ($i = 31; $i >= 0; $i--) {
            $value = ord($order[$i]) - ord($s[$i]) - $borrow;
            $borrow = $value < 0 ? 1 : 0;
            $difference = chr($value + 256 * $borrow).$difference;
        }

        return "$header.$payload.".rtrim(strtr(base64_encode(substr($bytes, 0, 32).$difference), '+/', '-_'), '=');
    }
}

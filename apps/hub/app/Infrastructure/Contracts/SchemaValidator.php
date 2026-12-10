<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Infrastructure\Contracts;

use App\Infrastructure\Cryptography\Json\JsonObject;
use InvalidArgumentException;
use Opis\JsonSchema\ValidationResult;
use Opis\JsonSchema\Validator;
use stdClass;

/**
 * Offline validation against the canonical schemas of packages/protocol (A0S-REV-03; S-4b configuration).
 *
 * Opis asserts the "uri" format more strictly than AJV and would reject two values the canonical HttpsUrl
 * pattern accepts. The contracts put shared structural rules in patterns and treat "format" as
 * validator-specific, so "uri" is narrowed to the rule AJV adds beyond the pattern: well-formed percent
 * escapes. "date-time" stays asserted. An unknown schema throws; it never counts as valid.
 */
final readonly class SchemaValidator
{
    private const string BASE = 'https://signport.invalid/schemas/v1/';

    private Validator $validator;

    public function __construct(string $schemaDirectory)
    {
        if (! is_dir($schemaDirectory.'/v1')) {
            throw new InvalidArgumentException('canonical schemas are not available');
        }
        $this->validator = new Validator;
        $this->validator->resolver()?->registerPrefix('https://signport.invalid/schemas/', $schemaDirectory);
        $this->validator->parser()->getFormatResolver()?->registerCallable(
            'string',
            'uri',
            static fn (string $value): bool => preg_match('/%(?![0-9A-Fa-f]{2})/', $value) !== 1,
        );
    }

    /**
     * @param  string  $schema  path below schemas/v1, optionally with a fragment
     * @param  mixed  $value  a StrictJson value
     */
    public function accepts(string $schema, mixed $value): bool
    {
        $unrepresentable = false;
        $data = self::toValidatorData($value, $unrepresentable);

        return ! $unrepresentable && $this->validate($data, self::BASE.$schema)->isValid();
    }

    /** @param  mixed  $data  as json_decode would return it (objects as stdClass) */
    public function validate(mixed $data, string $schemaUri): ValidationResult
    {
        return $this->validator->validate($data, $schemaUri);
    }

    private static function toValidatorData(mixed $value, bool &$unrepresentable): mixed
    {
        if ($value instanceof JsonObject) {
            $object = new stdClass;
            foreach ($value->members() as [$name, $member]) {
                // PHP objects cannot hold such a name; the closed schemas would reject it anyway.
                if (str_starts_with($name, "\0")) {
                    $unrepresentable = true;

                    continue;
                }
                $object->{$name} = self::toValidatorData($member, $unrepresentable);
            }

            return $object;
        }
        if (is_array($value)) {
            return array_map(function (mixed $item) use (&$unrepresentable): mixed {
                return self::toValidatorData($item, $unrepresentable);
            }, $value);
        }

        return $value;
    }
}

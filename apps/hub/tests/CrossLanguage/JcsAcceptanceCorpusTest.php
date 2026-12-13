<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Infrastructure\Cryptography\Jcs\Jcs;
use Random\Engine\Xoshiro256StarStar;
use Random\Randomizer;
use Tests\Support\Corpus;
use Tests\Support\Node;

/*
 * The full recorded differential corpus of the acceptance gate (AC-41, A0S-REV-02 conditions 9, 11 and 12; plan §6.3
 * and §29.3). The routine corpus of InteroperabilityTest stays bounded; multiplying it does not reach these figures,
 * so they are generated and counted here. Seeds are recorded so that any difference reproduces.
 */
const JCS_DOCUMENT_SEEDS = [2026121201, 2026121202, 2026121203, 2026121204, 2026121205, 2026121206, 2026121207, 2026121208, 2026121209, 2026121210];
const JCS_DOCUMENTS_PER_SEED = 10_000;
const JCS_TARGETED_SEED = 2026121211;
const JCS_PER_BAND = 50;
const JCS_RANDOM_SEED = 2026121212;
const JCS_RANDOM_DOUBLES = 1_000_000;

/**
 * Compares in bounded chunks and returns how many inputs were compared and which differ.
 *
 * @param  iterable<string>  $texts
 * @return array{int, list<string>}
 */
function jcsDifferences(iterable $texts): array
{
    $compared = 0;
    $differences = [];
    $chunk = [];
    $flush = function () use (&$compared, &$differences, &$chunk): void {
        $expected = Node::ask('jcs', array_map(fn (string $text): array => ['text' => $text], $chunk));
        foreach ($chunk as $i => $text) {
            if (Jcs::canonicalizeText($text) !== $expected[$i]) {
                $differences[] = $text;
            }
        }
        $compared += count($chunk);
        $chunk = [];
    };
    foreach ($texts as $text) {
        $chunk[] = $text;
        if (count($chunk) === 20_000) {
            $flush();
        }
    }
    if ($chunk !== []) {
        $flush();
    }

    return [$compared, array_slice($differences, 0, 20)];
}

/** The text of one double; it must denote exactly that double, or the recorded coverage would be fiction. */
function jcsNumberText(int $bits): string
{
    $double = unpack('E', pack('J', $bits))[1];
    $text = sprintf('%.17e', $double);
    if (pack('E', (float) $text) !== pack('J', $bits)) {
        throw new LogicException("the corpus text does not denote its double: $text");
    }

    return $text;
}

$onlyAtAcceptance = fn (): bool => (int) getenv('SIGNPORT_DIFF_SCALE') < 10;

it('matches canonicalize 5.1.0 on 10 seeds of 10000 documents', function (): void {
    $documents = (function (): Generator {
        foreach (JCS_DOCUMENT_SEEDS as $seed) {
            $corpus = new Corpus($seed);
            for ($i = 0; $i < JCS_DOCUMENTS_PER_SEED; $i++) {
                yield $corpus->document();
            }
        }
    })();

    expect(jcsDifferences($documents))->toBe([100_000, []]);
})->skip($onlyAtAcceptance, 'acceptance corpus: SIGNPORT_DIFF_SCALE=10');

it('matches canonicalize 5.1.0 on targeted doubles of every finite exponent band and around every power of ten', function (): void {
    $bands = [];
    $targeted = (function () use (&$bands): Generator {
        $random = new Randomizer(new Xoshiro256StarStar(JCS_TARGETED_SEED));
        $top = (1 << 52) - 1;
        // Exponent field 0 holds zero and the subnormals; 2047 is not finite.
        for ($exponent = 0; $exponent <= 2046; $exponent++) {
            $mantissas = [0, 1, 1 << 51, $top];
            while (count($mantissas) < JCS_PER_BAND) {
                $mantissas[] = $random->getInt(0, $top);
            }
            foreach ($mantissas as $i => $mantissa) {
                $bands[$exponent] = true;
                yield jcsNumberText((($i & 1) << 63) | ($exponent << 52) | $mantissa);
            }
        }
        for ($power = -323; $power <= 308; $power++) {
            $bits = unpack('J', pack('E', (float) "1e$power"))[1];
            foreach ([$bits - 1, $bits, $bits + 1] as $near) {
                yield jcsNumberText($near);
                yield jcsNumberText($near | (1 << 63));
            }
        }
    })();

    [$compared, $differences] = jcsDifferences($targeted);

    expect($differences)->toBe([])
        ->and($compared)->toBe(2047 * JCS_PER_BAND + 632 * 6)
        ->and(count($bands))->toBe(2047);
})->skip($onlyAtAcceptance, 'acceptance corpus: SIGNPORT_DIFF_SCALE=10');

it('matches canonicalize 5.1.0 on a million doubles of random bit patterns', function (): void {
    $doubles = (function (): Generator {
        $random = new Randomizer(new Xoshiro256StarStar(JCS_RANDOM_SEED));
        for ($produced = 0; $produced < JCS_RANDOM_DOUBLES;) {
            $bits = unpack('J', $random->getBytes(8))[1];
            if ((($bits >> 52) & 0x7FF) === 0x7FF) {
                continue;
            }
            $produced++;
            yield jcsNumberText($bits);
        }
    })();

    expect(jcsDifferences($doubles))->toBe([JCS_RANDOM_DOUBLES, []]);
})->skip($onlyAtAcceptance, 'acceptance corpus: SIGNPORT_DIFF_SCALE=10');

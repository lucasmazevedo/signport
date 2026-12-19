<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace Tests\Support;

/** Synthetic request bodies for the intake: exact sizes, and streams that fail the way a broken connection does. */
final class Streams
{
    /** @return resource */
    public static function of(string $bytes)
    {
        $stream = fopen('php://temp', 'w+b');
        fwrite($stream, $bytes);
        rewind($stream);

        return $stream;
    }

    /** A synthetic PDF of exactly $size bytes: the header, then filler (never a real document). */
    public static function pdf(int $size, string $marker = ''): string
    {
        $head = "%PDF-1.7\n% synthetic $marker\n";

        return $head.str_repeat('x', $size - strlen($head));
    }

    /** @return resource a stream that delivers $prefix and then fails ('fail') or stalls without ending ('stall') */
    public static function broken(string $prefix, string $how)
    {
        if (! in_array('signport-broken', stream_get_wrappers(), true)) {
            stream_wrapper_register('signport-broken', BrokenStream::class);
        }
        BrokenStream::$prefix = $prefix;
        BrokenStream::$how = $how;

        return fopen('signport-broken://body', 'rb');
    }
}

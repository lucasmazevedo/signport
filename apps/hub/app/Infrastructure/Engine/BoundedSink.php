<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Infrastructure\Engine;

use GuzzleHttp\Psr7\StreamDecoratorTrait;
use GuzzleHttp\Psr7\Utils;
use Psr\Http\Message\StreamInterface;
use RuntimeException;

/**
 * The write-time response sink (A0S-REV-04 conditions 2–4). cURL hands every chunk of the body that the application
 * would receive, after any decoding, to write(); the sink refuses the chunk that would pass the limit, so an oversized
 * body is never buffered and then rejected afterwards. Counting wire bytes with a progress callback would miss decoded
 * content, which is why the Engine channel also refuses any Content-Encoding.
 */
final class BoundedSink implements StreamInterface
{
    use StreamDecoratorTrait;

    private readonly StreamInterface $stream;

    private int $received = 0;

    public bool $exceeded = false;

    public function __construct(private readonly int $limit)
    {
        $this->stream = Utils::streamFor(Utils::tryFopen('php://temp', 'w+'));
    }

    public function write(string $string): int
    {
        if ($this->received + strlen($string) > $this->limit) {
            $this->exceeded = true;
            throw new RuntimeException('response body over the limit');
        }
        $this->received += strlen($string);

        return $this->stream->write($string);
    }

    public function bytes(): string
    {
        $this->stream->rewind();

        return $this->stream->getContents();
    }

    public function received(): int
    {
        return $this->received;
    }

    protected function createStream(): StreamInterface
    {
        return $this->stream;
    }
}

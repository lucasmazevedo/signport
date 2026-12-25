<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Http\Controllers\Web\Documents;

use App\Domain\Documents\DocumentDetail;
use App\Domain\Documents\DocumentLibrary;
use App\Domain\Documents\DocumentSummary;
use App\Domain\DomainRefused;
use App\Domain\Refusal;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Inertia\Inertia;
use Inertia\Response;

/**
 * The documents of the signed-in person's workspace: the list, one document and archiving. It shows what the document
 * domain records and nothing else; the tenant always comes from the server's own record of the user (ActingUser).
 */
final readonly class DocumentsController
{
    public function __construct(private DocumentLibrary $library, private ActingUser $acting) {}

    public function index(Request $request): Response
    {
        $actor = $this->acting->of($request);
        $archived = $request->query('estado') === 'arquivados';
        $search = self::text($request->query('q'));
        $cursor = self::text($request->query('cursor'));
        try {
            $page = $this->library->list($actor, $archived, $search, $cursor);
        } catch (DomainRefused $refused) {
            // A cursor that is not one of ours (a stale or edited link): show the first page instead of an error.
            if ($refused->refusal !== Refusal::Conflict) {
                throw $refused;
            }
            $cursor = null;
            $page = $this->library->list($actor, $archived, $search);
        }

        return Inertia::render('app/documents/index', [
            'documents' => array_map(self::summary(...), $page->items),
            'nextCursor' => $page->nextCursor,
            'filters' => ['q' => $search ?? '', 'estado' => $archived ? 'arquivados' : 'ativos', 'cursor' => $cursor],
            'counts' => $this->library->counts($actor),
            'limits' => self::limits(),
        ]);
    }

    public function show(Request $request, string $document): Response
    {
        return $this->render($request, $document, []);
    }

    public function archive(Request $request, string $document): Response|RedirectResponse
    {
        $actor = $this->acting->of($request);
        try {
            $this->library->archive($actor, $document);
        } catch (DomainRefused $refused) {
            // Only a document that is still in use is refused with a reason a person can act on; the rest is an error page.
            if ($refused->refusal !== Refusal::Conflict) {
                throw $refused;
            }

            return $this->render($request, $document, ['archive' => 'Este documento tem uma solicitação de assinatura em andamento e não pode ser arquivado agora.']);
        }

        return redirect('/documentos', 303)->with('status', 'Documento arquivado. Ele continua guardado e aparece em “Arquivados”.');
    }

    /** @param  array<string, string>  $errors */
    private function render(Request $request, string $document, array $errors): Response
    {
        $detail = $this->library->find($this->acting->of($request), $document);
        $wanted = $request->query('versao');
        $viewing = is_string($wanted) && ctype_digit($wanted) ? (int) $wanted : 0;
        $numbers = array_map(static fn ($version): int => $version->number, $detail->versions);

        return Inertia::render('app/documents/show', [
            'document' => self::detail($detail),
            'viewing' => in_array($viewing, $numbers, true) ? $viewing : ($numbers[0] ?? 1),
            // A personal workspace belongs to its owner, who is its administrator; the domain checks it again on archive.
            'canArchive' => true,
            'limits' => self::limits(),
            'errors' => $errors,
        ]);
    }

    private static function text(mixed $value): ?string
    {
        // Text that is not valid UTF-8 is not a name anyone searched for (and could not be sent back to the page as JSON).
        return is_string($value) && $value !== '' && mb_check_encoding($value, 'UTF-8') ? $value : null;
    }

    /** @return array{maxBytes: int} */
    public static function limits(): array
    {
        $max = config('signport.max_document_bytes');

        return ['maxBytes' => is_int($max) ? $max : 20 * 1024 * 1024];
    }

    /** @return array<string, mixed> */
    public static function summary(DocumentSummary $document): array
    {
        return [
            'id' => $document->id, 'name' => $document->fileName, 'typeLabel' => $document->typeLabel, 'createdAt' => $document->createdAt,
            'archivedAt' => $document->archivedAt, 'version' => $document->versionNumber, 'sizeBytes' => $document->sizeBytes,
            'updatedAt' => $document->currentVersionAt,
        ];
    }

    /** @return array<string, mixed> */
    private static function detail(DocumentDetail $detail): array
    {
        return [
            ...self::summary($detail->document),
            'versions' => array_map(static fn ($v): array => ['number' => $v->number, 'sizeBytes' => $v->sizeBytes, 'sha256' => $v->sha256, 'createdAt' => $v->createdAt], $detail->versions),
            'requests' => array_map(static fn ($r): array => ['id' => $r->id, 'version' => $r->versionNumber, 'status' => $r->status, 'signed' => $r->signed], $detail->requests),
        ];
    }
}

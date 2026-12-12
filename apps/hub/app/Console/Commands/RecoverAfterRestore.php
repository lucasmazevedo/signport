<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Console\Commands;

use App\Domain\Installation\IdentityUnavailable;
use App\Domain\Installation\Keys\KeyCommandRefused;
use App\Domain\Installation\OperatingMode;
use App\Domain\Installation\RecoveryRefused;
use App\Domain\Installation\RestoreRecovery;
use App\Infrastructure\Cryptography\Keyring\KeyringUnavailable;
use App\Infrastructure\Cryptography\Sealing\Uuid;
use App\Infrastructure\Database\RestoreAdmission;
use App\Infrastructure\Files\FileProblem;
use Illuminate\Console\Command;
use Illuminate\Support\Facades\DB;
use PDOException;

final class RecoverAfterRestore extends Command
{
    protected $signature = 'signport:recover-after-restore
        {--begin : Begin or resume under closed database admission}
        {--new : Declare a new restore}
        {--resume= : Resume an interrupted execution by recovery UUID}
        {--source= : Label of the restored snapshot}
        {--preserved-keyring : Attest that the keyring and tombstones were preserved independently of the restore}
        {--runtime-verifier-file= : Private file containing the new SCRAM verifier}
        {--finish= : Check the recovery invariants and finish by recovery UUID}
        {--reopen= : Reopen after finish by recovery UUID}';

    protected $description = 'Recover a restored Hub under the controlled PostgreSQL admission fence';

    public function handle(OperatingMode $mode): int
    {
        $begin = $this->option('begin') === true;
        $new = $this->option('new') === true;
        $resume = $this->option('resume');
        $finish = $this->option('finish');
        $reopen = $this->option('reopen');
        $source = $this->option('source');
        $preservedKeyring = $this->option('preserved-keyring') === true;
        $verifier = $this->option('runtime-verifier-file');
        if ($mode->modeRefusalReason() !== null) {
            $this->error('recovery requires a usable non-production operating mode');

            return self::FAILURE;
        }
        $phases = (int) $begin + (int) is_string($finish) + (int) is_string($reopen);
        if ($phases !== 1 || ($begin && $new === is_string($resume)) || (! $begin && ($new || $resume !== null))
            || ($new && ! is_string($source)) || (! $new && ($preservedKeyring || $source !== null))) {
            $this->error('use --begin --new --source, --begin --resume, --finish or --reopen');

            return self::INVALID;
        }
        foreach ([$resume, $finish, $reopen] as $id) {
            if ($id !== null && (! is_string($id) || ! Uuid::isCanonical($id))) {
                $this->error('a canonical recovery UUID is required');

                return self::INVALID;
            }
        }

        $default = DB::getDefaultConnection();
        try {
            $owner = DB::connection('recovery');
            $runtime = DB::connection('pgsql');
            $admission = new RestoreAdmission($owner, $runtime);
            DB::setDefaultConnection('recovery');
            $recovery = app()->makeWith(RestoreRecovery::class, ['admission' => $admission]);
            $path = is_string($verifier) ? $verifier : '';
            if ($new && is_string($source)) {
                $this->info($recovery->begin($source, ! $preservedKeyring, $path));
            } elseif (is_string($resume)) {
                $recovery->resume($resume, $path);
            } elseif (is_string($finish)) {
                $recovery->finish($finish);
            } elseif (is_string($reopen)) {
                if (! $recovery->reopen($reopen)) {
                    $this->warn('runtime admission is pending verification: keep workers stopped, apply the normal profile and new credential, then retry --reopen');

                    return self::FAILURE;
                }
            }

            return self::SUCCESS;
        } catch (RecoveryRefused|FileProblem|KeyringUnavailable|KeyCommandRefused|IdentityUnavailable $error) {
            $this->error($error->getMessage());
        } catch (PDOException) {
            $this->error('a database recovery operation failed; review the fence and the journal before retrying');
        } finally {
            DB::setDefaultConnection($default);
            DB::disconnect('recovery');
        }

        return self::FAILURE;
    }
}

<?php
declare(strict_types=1);
namespace FediE2EE\PKD\Verification;

use FediE2EE\PKD\Crypto\Exceptions\{
    InputException,
    JsonException,
};
use SodiumException;
use FediE2EE\PKD\Exceptions\{
    UnknownState
};
use JsonException as BaseJsonException;
use Random\RandomException;
use function bin2hex,
    clearstatcache,
    fclose,
    file_exists,
    file_get_contents,
    flock,
    fopen,
    fsync,
    fwrite,
    hash,
    is_dir,
    is_file,
    is_writable,
    random_bytes,
    rename,
    strlen,
    unlink;

final readonly class StateStore
{
    /**
     * @throws UnknownState
     */
    public function __construct(private string $directory)
    {
        if (!is_dir($directory)) {
            throw new UnknownState('Verification state directory does not exist');
        }
        if (!is_writable($directory)) {
            throw new UnknownState('Verification state directory is not writable');
        }
    }

    private function path(string $log): string
    {
        return $this->directory . DIRECTORY_SEPARATOR . hash('sha256', $log) . '.json';
    }

    /**
     * @api
     *
     * @throws UnknownState
     */
    public function load(string $log): ?string
    {
        $path = $this->path($log);
        clearstatcache(true, $path);
        if (!file_exists($path)) {
            return null;
        }
        $value = file_get_contents($path);
        if ($value === false) {
            throw new UnknownState('Cannot read saved state');
        }
        if ($value === '') {
            throw new UnknownState('Saved state is empty');
        }
        return $value;
    }

    /**
     * @throws BaseJsonException
     * @throws InputException
     * @throws JsonException
     * @throws RandomException
     * @throws SodiumException
     * @throws UnknownState
     */
    public function import(string $log, string $snapshot): void
    {
        // The lookup policy is checked when the imported state is used.
        ReplayState::restore($log, $snapshot, null);
        $this->save($log, null, $snapshot);
    }

    /**
     * @throws RandomException
     * @throws UnknownState
     */
    public function save(string $log, ?string $expected, string $snapshot): void
    {
        $path = $this->path($log);
        $lock = fopen($path . '.lock', 'c');
        if (!$lock) {
            throw new UnknownState('Cannot open verification state lock');
        }
        $temporary = $path . '.' . bin2hex(random_bytes(16));
        try {
            if (!flock($lock, LOCK_EX)) {
                throw new UnknownState('Cannot lock verification state');
            }
            if ($this->load($log) !== $expected) {
                throw new UnknownState('Verification state changed concurrently. Retry the lookup.');
            }
            $file = fopen($temporary, 'xb');
            if (!$file) {
                throw new UnknownState('Cannot open verification state');
            }
            try {
                if (fwrite($file, $snapshot) !== strlen($snapshot)) {
                    throw new UnknownState('Incomplete verification state write');
                }
                if (!fsync($file)) {
                    throw new UnknownState('Cannot flush verification state');
                }
            } finally {
                fclose($file);
            }
            if (!rename($temporary, $path)) {
                throw new UnknownState('Cannot persist verification state');
            }
        } finally {
            if (is_file($temporary)) {
                unlink($temporary);
            }
            fclose($lock);
        }
    }
}

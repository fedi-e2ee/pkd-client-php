<?php
declare(strict_types=1);
namespace FediE2EE\PKD\Verification;

use FediE2EE\PKD\Crypto\Protocol\{
    CanonicalJson,
    Cosignature,
    LogEntry
};
use FediE2EE\PKD\Crypto\Exceptions\{
    BundleException,
    CryptoException,
    JsonException,
    NotImplementedException,
};
use FediE2EE\PKD\Crypto\PublicKey;
use FediE2EE\PKD\Exceptions\{
    ClientException,
    UnknownState
};
use JsonException as BaseJsonException;
use ParagonIE\PQCrypto\Exception\MLDSAInternalException;
use SodiumException;
use stdClass;
use function array_values, count, is_int, is_string, krsort, property_exists, time;

final readonly class Policy
{
    /**
     * @param array<array-key, PublicKey> $logKeys                   First authorized leaf index => key
     * @param array<array-key, PublicKey> $witnesses                 Trusted witness origin => current key
     * @param array<string, PublicKey|array<int, PublicKey>> $peers  Checkpoint senders by log URL
     *
     * @throws ClientException
     * @throws CryptoException
     */
    public function __construct(
        public string $logUrl,
        public array $logKeys,
        public array $witnesses,
        public int $threshold,
        public StateStore $store,
        public int $maxAge = 300,
        public int $skew = 30,
        public array $peers = [],
        public int $maxRecords = 10000,
        public ?Head $pinnedHead = null,
    ) {
        Wire::https($logUrl);
        if (!$logKeys) {
            throw new ClientException('At least one directory log key is required');
        }
        if ($threshold < 1) {
            throw new ClientException('Witness threshold must be positive');
        }
        if ($threshold > count($witnesses)) {
            throw new ClientException('Witness threshold exceeds the number of witnesses');
        }
        if ($maxAge < 1) {
            throw new ClientException('Maximum observation age must be positive');
        }
        if ($skew < 0) {
            throw new ClientException('Clock skew must be nonnegative');
        }
        if ($maxRecords < 1) {
            throw new ClientException('Replay limit must be positive');
        }
        if (PHP_INT_SIZE < 8) {
            throw new ClientException('Verified lookups require 64-bit integers');
        }
        $seen = [];
        foreach ($witnesses as $id => $key) {
            if (!is_string($id)) {
                throw new ClientException('Witness identity must be a string');
            }
            if ($id === '') {
                throw new ClientException('Witness identity cannot be empty');
            }
            if (isset($seen[$key->toString()])) {
                throw new ClientException('Witness identities must have distinct pinned keys');
            }
            LogEntry::assertKeyIsAllowed($key);
            $seen[$key->toString()] = true;
        }
        foreach ([$logKeys, ...array_values($peers)] as $schedule) {
            foreach ($schedule instanceof PublicKey ? [$schedule] : $schedule as $first => $key) {
                if (!is_int($first)) {
                    throw new ClientException('Rotation position must be an integer');
                }
                if ($first < 0) {
                    throw new ClientException('Rotation position must be nonnegative');
                }
                LogEntry::assertKeyIsAllowed($key);
            }
        }
    }

    /**
     * @throws ClientException
     * @throws UnknownState
     */
    public function keyAt(int $index, ?string $peer = null): PublicKey
    {
        $schedule = $peer === null ? $this->logKeys : ($this->peers[$peer] ?? null);
        if ($schedule === null) {
            throw new ClientException('Untrusted checkpoint sender');
        }
        if ($schedule instanceof PublicKey) {
            return $schedule;
        }
        krsort($schedule, SORT_NUMERIC);
        foreach ($schedule as $start => $key) {
            if ($index >= $start) {
                return $key;
            }
        }
        throw new UnknownState('Missing authorized historical signing key');
    }

    private function isFresh(int $observed, int $now): bool
    {
        if ($observed < $now - $this->maxAge) {
            return false;
        }
        return $observed <= $now + $this->skew;
    }

    /**
     * @return array<string, string> Verified signed observations by identity
     *
     * @throws BaseJsonException
     * @throws BundleException
     * @throws ClientException
     * @throws CryptoException
     * @throws JsonException
     * @throws MLDSAInternalException
     * @throws NotImplementedException
     * @throws SodiumException
     * @throws UnknownState
     */
    public function observations(Head $head, stdClass $response): array
    {
        if (!property_exists($response, 'witnesses')) {
            throw new UnknownState('Missing witness evidence');
        }
        $accepted = [];
        $now = time();
        foreach (Wire::rows($response, 'witnesses') as $row) {
            $id = Wire::field($row, 'witness');
            if (!isset($this->witnesses[$id])) {
                continue;
            }
            if (isset($accepted[$id])) {
                continue;
            }
            $json = Wire::field($row, 'cosignature');
            $token = CanonicalJson::object($json);
            $observed = Wire::timestamp($token, 'current-time');
            Wire::bytes(Wire::field($token, 'signature'), 2420);
            if (!Cosignature::verifyHead(
                $this->witnesses[$id],
                $json,
                $this->logUrl,
                (string) $head->size,
                $head->root
            )) {
                throw new ClientException('Witness signed a different head');
            }
            if ($this->isFresh($observed, $now)) {
                $accepted[$id] = $json;
            }
        }
        if (count($accepted) < $this->threshold) {
            throw new UnknownState('Insufficient distinct, fresh witness observations');
        }
        return $accepted;
    }

    /**
     * @param array<string, string> $observations
     *
     * @throws BaseJsonException
     * @throws BundleException
     * @throws ClientException
     * @throws UnknownState
     */
    public function checkFreshness(array $observations): void
    {
        $now = time();
        $count = 0;
        foreach ($observations as $json) {
            $observed = Wire::timestamp(CanonicalJson::object($json), 'current-time');
            if ($this->isFresh($observed, $now)) {
                ++$count;
            }
        }
        if ($count < $this->threshold) {
            throw new UnknownState('Witness observations expired during replay');
        }
    }
}

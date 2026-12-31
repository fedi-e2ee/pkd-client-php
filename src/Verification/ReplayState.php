<?php
declare(strict_types=1);
namespace FediE2EE\PKD\Verification;

use FediE2EE\PKD\Crypto\{
    Merkle\IncrementalTree,
    PublicKey,
    Revocation
};
use FediE2EE\PKD\Crypto\Exceptions\{
    CryptoException,
    InputException,
    JsonException,
    NotImplementedException
};
use FediE2EE\PKD\Exceptions\{
    ClientException,
    UnknownState
};
use JsonException as BaseJsonException;
use ParagonIE\PQCrypto\Exception\MLDSAInternalException;
use SodiumException;
use function array_fill_keys,
    array_keys,
    count,
    hash,
    intdiv,
    is_array,
    is_bool,
    is_int,
    is_string,
    json_decode,
    json_encode,
    ksort;

/**
 * @phpstan-type Enrollment array{index: int, root: string, entry: string, created: string, original: string}
 * @phpstan-type Auxiliary array{
 *     index: int,
 *     root: string,
 *     entry: string,
 *     created: string,
 *     original: string,
 *     type: string,
 *     data: string
 * }
 * @phpstan-type Actor array{
 *     keys: array<string, Enrollment>,
 *     aux: array<string, Auxiliary>,
 *     revoked: array<string, true>,
 *     revoked-aux: array<string, true>,
 *     fireproof: bool
 * }
 */
final class ReplayState
{
    private const EMPTY_ACTOR = [
        'keys' => [],
        'aux' => [],
        'revoked' => [],
        'revoked-aux' => [],
        'fireproof' => false,
    ];

    /** @var array<string, Actor> */
    private array $actors = [];
    /** @var array<string, true> */
    private array $global = [];
    /** @var array<string, true> */
    private array $seen = [];
    /** @var array<string, int> */
    private array $sizes = [];
    /** @var array<string, array<string, string>> */
    private array $checkpoints = [];

    private function __construct(
        private readonly string $log,
        private readonly IncrementalTree $tree
    ) {}

    /**
     * @throws BaseJsonException
     * @throws ClientException
     * @throws InputException
     * @throws JsonException
     * @throws SodiumException
     * @throws UnknownState
     */
    public static function restore(string $log, ?string $snapshot, ?Policy $policy): self
    {
        if ($snapshot === null) {
            return new self($log, new IncrementalTree());
        }
        $saved = json_decode($snapshot, true, flags: JSON_THROW_ON_ERROR);
        if (!is_array($saved)) {
            throw new UnknownState('Invalid replay snapshot');
        }
        if (!is_string($saved['tree'] ?? null)) {
            throw new UnknownState('Missing saved tree');
        }
        $checksum = $saved['checksum'] ?? null;
        unset($saved['checksum']);
        if (($saved['log'] ?? null) !== $log) {
            throw new UnknownState('Snapshot belongs to a different directory');
        }
        if (($saved['version'] ?? null) !== 2) {
            throw new UnknownState('Unsupported replay snapshot version');
        }
        if ($checksum !== hash('sha256', json_encode($saved, JSON_THROW_ON_ERROR))) {
            throw new UnknownState('Replay snapshot checksum mismatch');
        }
        if (!is_string($saved['authorization'] ?? null)) {
            throw new UnknownState('Missing saved authorization');
        }
        $tree = IncrementalTree::fromJson($saved['tree']);
        $state = new self($log, $tree);
        self::validateSnapshot($saved);
        $state->actors = $saved['actors'];
        $state->global = $saved['global'];
        $state->seen = $saved['seen'];
        $state->sizes = $saved['sizes'];
        $state->checkpoints = $saved['checkpoints'];
        if ($tree->getHashAlgorithm() !== 'sha256') {
            throw new UnknownState('Invalid saved tree hash algorithm');
        }
        if ($saved['root'] !== $tree->getEncodedRoot()) {
            throw new UnknownState('Saved root does not match the tree');
        }
        if ($saved['size'] !== $tree->getSize()) {
            throw new UnknownState('Saved size does not match the tree');
        }
        if (!$saved['observations']) {
            throw new UnknownState('Missing saved witness observations');
        }
        if (count($state->sizes) !== $tree->getSize()) {
            throw new UnknownState('Saved prefix count does not match the tree size');
        }
        if ($policy !== null) {
            if ($saved['authorization'] !== $state->authorization($policy)) {
                throw new UnknownState('Signing key authorization changed for saved history');
            }
        }
        return $state;
    }

    /**
     * Only include keys covering the saved prefix and peers whose checkpoints were verified.
     *
     * @throws BaseJsonException
     * @throws ClientException
     * @throws UnknownState
     */
    private function authorization(Policy $policy): string
    {
        $keys = [];
        foreach ($policy->logKeys as $start => $key) {
            if ($start < $this->tree->getSize()) {
                $keys[$start] = $key->toString();
            }
        }
        ksort($keys, SORT_NUMERIC);

        $peers = [];
        foreach ($this->checkpoints as $root => $fields) {
            if (!isset($this->sizes[$root])) {
                throw new UnknownState('Missing checkpoint position');
            }
            if (!isset($fields['from-directory'])) {
                throw new UnknownState('Missing checkpoint sender');
            }
            $index = $this->sizes[$root] - 1;
            $peers[$index] = $policy->keyAt($index, $fields['from-directory'])->toString();
        }
        return hash('sha256', json_encode([$keys, $peers], JSON_THROW_ON_ERROR));
    }

    /**
     * @param array<array-key, mixed> $saved
     * @phpstan-assert array{
     *     actors: array<string, Actor>,
     *     global: array<string, true>,
     *     seen: array<string, true>,
     *     sizes: array<string, int>,
     *     checkpoints: array<string, array<string, string>>,
     *     root: string,
     *     size: int,
     *     observations: array<string, string>,
     *     ...
     * } $saved
     *
     * @throws UnknownState
     */
    private static function validateSnapshot(array $saved): void
    {
        foreach (['actors', 'global', 'seen', 'sizes', 'checkpoints', 'observations'] as $name) {
            if (!is_array($saved[$name] ?? null)) {
                throw new UnknownState('Missing saved replay state');
            }
        }
        if (!is_string($saved['root'] ?? null)) {
            throw new UnknownState('Missing saved root');
        }
        if (!is_int($saved['size'] ?? null)) {
            throw new UnknownState('Missing saved size');
        }
        foreach ($saved['actors'] as $id => $actor) {
            if (!is_string($id)) {
                throw new UnknownState('Invalid saved Actor ID');
            }
            if (!is_array($actor)) {
                throw new UnknownState('Invalid saved Actor');
            }
            if (!is_bool($actor['fireproof'] ?? null)) {
                throw new UnknownState('Invalid saved Fireproof flag');
            }
            foreach (['keys', 'aux', 'revoked', 'revoked-aux'] as $map) {
                if (!is_array($actor[$map] ?? null)) {
                    throw new UnknownState('Incomplete saved Actor');
                }
            }
            foreach ($actor['keys'] as $row) {
                self::validateEnrollment($row, $saved['sizes']);
            }
            foreach ($actor['aux'] as $row) {
                self::validateEnrollment($row, $saved['sizes']);
                if (!is_string($row['type'] ?? null)) {
                    throw new UnknownState('Invalid saved auxiliary type');
                }
                if (!is_string($row['data'] ?? null)) {
                    throw new UnknownState('Invalid saved auxiliary data');
                }
            }
        }
    }

    /**
     * @param array<array-key, mixed> $sizes
     * @phpstan-assert array<array-key, mixed> $row
     *
     * @throws UnknownState
     */
    private static function validateEnrollment(mixed $row, array $sizes): void
    {
        if (!is_array($row)) {
            throw new UnknownState('Invalid saved enrollment');
        }
        if (!is_int($row['index'] ?? null)) {
            throw new UnknownState('Invalid saved enrollment index');
        }
        foreach (['root', 'entry', 'created', 'original'] as $field) {
            if (!is_string($row[$field] ?? null)) {
                throw new UnknownState("Invalid saved enrollment field $field");
            }
        }
        if (($sizes[$row['root']] ?? null) !== $row['index'] + 1) {
            throw new UnknownState('Saved enrollment index does not match its prefix');
        }
    }

    /**
     * @param array<string, string> $observations
     *
     * @throws BaseJsonException
     * @throws ClientException
     * @throws JsonException
     * @throws UnknownState
     */
    public function export(array $observations, Policy $policy): string
    {
        $saved = [
            'authorization' => $this->authorization($policy),
            'version' => 2, 'log' => $this->log, 'root' => $this->tree->getEncodedRoot(),
            'size' => $this->tree->getSize(), 'tree' => $this->tree->toJson(),
            'observations' => $observations, 'actors' => $this->actors, 'global' => $this->global,
            'sizes' => $this->sizes, 'seen' => $this->seen, 'checkpoints' => $this->checkpoints,
        ];
        $saved['checksum'] = hash('sha256', json_encode($saved, JSON_THROW_ON_ERROR));
        return json_encode($saved, JSON_THROW_ON_ERROR);
    }

    /**
     * @throws ClientException
     */
    public function head(): Head
    {
        return new Head($this->tree->getSize(), $this->tree->getEncodedRoot());
    }

    public function includes(Head $head): bool
    {
        if ($head->size === 0) {
            return true;
        }
        return ($this->sizes[$head->root] ?? null) === $head->size;
    }

    /**
     * @return array<string, Enrollment|Auxiliary>
     */
    public function active(string $actor, bool $aux): array
    {
        return $this->actors[$actor][$aux ? 'aux' : 'keys'] ?? [];
    }

    /**
     * @throws ClientException
     */
    private function recent(string $root, bool $checkpoint): void
    {
        $size = $this->tree->getSize();
        if ($size === 0) {
            $expected = $checkpoint ? Wire::EMPTY : Wire::FIRST;
            if ($root !== $expected) {
                throw new ClientException('Invalid initial admission root');
            }
            return;
        }
        if (!isset($this->sizes[$root])) {
            throw new ClientException('Unknown admission root');
        }
        $age = $size - $this->sizes[$root];
        if ($age > intdiv($size, 2)) {
            throw new ClientException('Stale admission root');
        }
    }

    /**
     * @throws ClientException
     * @throws MLDSAInternalException
     * @throws NotImplementedException
     * @throws SodiumException
     * @throws UnknownState
     */
    public function append(Record $record, string $root, string $created, Policy $policy): void
    {
        $index = $this->tree->getSize();
        $fields = $record->fields;
        if ($record->action === 'RevokeKeyThirdParty') {
            $this->revokeEverywhere($fields['revocation-token']);
        } else {
            $id = hash('sha256', $record->input);
            if (isset($this->seen[$id])) {
                throw new ClientException('Repeated signed action');
            }
            if ($record->action === 'Checkpoint') {
                $sender = Wire::https($fields['from-directory']);
                $key = $policy->keyAt($index, $sender);
                $this->recent($fields['to-validated-root'], true);
                Wire::root($fields['from-root']);
                if ($fields['from-root'] === Wire::FIRST) {
                    throw new ClientException('Checkpoint cannot use the first-message sentinel');
                }
                if ($fields['to-directory'] !== $this->log) {
                    throw new ClientException('Wrong checkpoint destination');
                }
                if (Wire::key($fields['from-public-key'])->toString() !== $key->toString()) {
                    throw new ClientException('Incorrect checkpoint sender key');
                }
                if (!$key->verify($record->signature, $record->input)) {
                    throw new ClientException('Invalid checkpoint signature');
                }
                $this->checkpoints[$root] = $fields;
            } else {
                $this->recent($record->recent, false);
                $this->transition($record, [
                    'index' => $index, 'root' => $root, 'entry' => hash('sha256', $record->entry),
                    'created' => $created, 'original' => $fields['actor'] ?? $fields['old-actor'],
                ]);
            }
            $this->seen[$id] = true;
        }
        $this->tree->addLeaf($record->entry);
        if ($this->tree->getEncodedRoot() !== $root) {
            throw new ClientException('History is not a contiguous log extension');
        }
        $this->sizes[$root] = $index + 1;
    }

    /**
     * @throws ClientException
     * @throws CryptoException
     */
    private function revokeEverywhere(string $token): void
    {
        $identity = (new Revocation())->verifiedIdentity($token);
        if (!is_string($identity['public-key'] ?? null)) {
            throw new ClientException('Invalid revocation identity');
        }
        // V1 tokens authorize exactly one algorithm and a fixed-width raw key.
        $key = (new PublicKey($identity['public-key'], 'mldsa44'))->toString();
        if (isset($this->global[$key])) {
            throw new ClientException('Duplicate revocation token in history');
        }
        $this->global[$key] = true;
        foreach ($this->actors as &$actor) {
            if (!isset($actor['keys'][$key])) {
                continue;
            }
            unset($actor['keys'][$key]);
            $actor['revoked'][$key] = true;
            if (!$actor['keys']) {
                self::clearAux($actor);
            }
        }
    }

    /**
     * @param Actor $actor
     */
    private static function clearAux(array &$actor): void
    {
        $actor['revoked-aux'] += array_fill_keys(array_keys($actor['aux']), true);
        $actor['aux'] = [];
    }

    /**
     * @param Enrollment $provenance
     *
     * @throws ClientException
     * @throws MLDSAInternalException
     * @throws NotImplementedException
     * @throws SodiumException
     */
    private function transition(Record $record, array $provenance): void
    {
        $m = $record->fields;
        $id = $m['old-actor'] ?? $m['actor'];
        $action = $record->action;
        if (!isset($this->actors[$id])) {
            if ($action !== 'AddKey') {
                throw new ClientException('Action for unknown Actor');
            }
            $this->actors[$id] = self::EMPTY_ACTOR;
        }
        $actor = &$this->actors[$id];
        $key = $m['public-key'] ?? '';
        $signers = $actor['keys'];
        if ($action === 'BurnDown') {
            if ($actor['fireproof']) {
                throw new ClientException('Ineligible reset target is Fireproof');
            }
            if (!Wire::sameOrigin($id, $m['operator'])) {
                throw new ClientException('Ineligible reset target has a different origin');
            }
            $signers = $this->actors[$m['operator']]['keys'] ?? [];
        } elseif ($action === 'AddKey') {
            if (!$signers) {
                $signers = [$key => true];
            }
        } elseif ($action === 'RevokeKey') {
            unset($signers[$key]);
        }
        $authorized = false;
        foreach ($signers as $candidate => $_) {
            if (Wire::key($candidate)->verify($record->signature, $record->input)) {
                $authorized = true;
                break;
            }
        }
        if (!$authorized) {
            throw new ClientException('No authorized signer for ' . $action);
        }
        switch ($action) {
            case 'AddKey':
                if (isset($this->global[$key])) {
                    throw new ClientException('Globally revoked key');
                }
                if (isset($actor['revoked'][$key])) {
                    throw new ClientException('Previously revoked Actor key');
                }
                if (isset($actor['keys'][$key])) {
                    throw new ClientException('Duplicate key enrollment');
                }
                $actor['keys'][$key] = $provenance;
                break;
            case 'RevokeKey':
                if (!isset($actor['keys'][$key])) {
                    throw new ClientException('Revocation of inactive key');
                }
                unset($actor['keys'][$key]);
                $actor['revoked'][$key] = true;
                break;
            case 'MoveIdentity':
                $destination = $m['new-actor'];
                if ($destination === $id) {
                    throw new ClientException('Cannot move to the same Actor');
                }
                if (($this->actors[$destination] ?? self::EMPTY_ACTOR) !== self::EMPTY_ACTOR) {
                    throw new ClientException('Move destination already has state');
                }
                $this->actors[$destination] = $actor;
                $actor = self::EMPTY_ACTOR;
                break;
            case 'Fireproof':
            case 'UndoFireproof':
                $enabled = $action === 'Fireproof';
                if ($actor['fireproof'] === $enabled) {
                    throw new ClientException('Invalid Fireproof transition');
                }
                $actor['fireproof'] = $enabled;
                break;
            case 'BurnDown':
                $actor['revoked'] += array_fill_keys(array_keys($actor['keys']), true);
                $actor['keys'] = [];
                self::clearAux($actor);
                break;
            case 'AddAuxData':
                if (isset($actor['aux'][$m['aux-id']])) {
                    throw new ClientException('Duplicate auxiliary enrollment');
                }
                $actor['aux'][$m['aux-id']] = $provenance + ['type' => $m['aux-type'], 'data' => $m['aux-data']];
                break;
            case 'RevokeAuxData':
                if (($actor['aux'][$m['aux-id']]['type'] ?? null) !== $m['aux-type']) {
                    throw new ClientException('Revocation of unknown auxiliary data');
                }
                unset($actor['aux'][$m['aux-id']]);
                $actor['revoked-aux'][$m['aux-id']] = true;
                break;
            default:
                throw new ClientException('Unsupported action');
        }
    }
}

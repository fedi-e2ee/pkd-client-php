<?php
declare(strict_types=1);
namespace FediE2EE\PKD\Verification;

use Closure;
use FediE2EE\PKD\Exceptions\{
    ClientException,
    UnknownState
};
use FediE2EE\PKD\Crypto\Exceptions\{
    InputException,
    NotImplementedException
};
use FediE2EE\PKD\Extensions\Registry;
use FediE2EE\PKD\Values\{
    ActiveSet,
    AuxData,
    HistoricalEnrollment,
    VerifiedAuxData,
    VerifiedPublicKey
};
use JsonException;
use SodiumException;
use stdClass;
use function array_filter, array_values, hash, property_exists, rawurlencode;

final readonly class LookupVerifier
{
    /**
     * @param Closure(string, string): stdClass $get Authenticated, context-checked GET
     */
    public function __construct(private Policy $policy, private Registry $registry, private Closure $get) {}

    /**
     * @return array<string, string>
     *
     * @throws ClientException
     * @throws UnknownState
     */
    private function observations(Head $head): array
    {
        $history = ($this->get)('history', 'history');
        Wire::timestamp($history, 'current-time');
        Wire::timestamp($history, 'created');
        if (!$head->equals(Head::parse($history))) {
            throw new UnknownState('Directory head changed during lookup. Retry the entire lookup.');
        }
        return $this->policy->observations($head, $history);
    }

    /**
     * @throws ClientException
     * @throws UnknownState
     */
    public function enrollment(string $root): HistoricalEnrollment
    {
        Wire::root($root);
        $view = ($this->get)('history/view/' . rawurlencode($root), 'history/view');
        $head = Head::parse($view);
        $index = $this->checkView($view, $head, $root);
        $observations = $this->observations($head);
        $this->checkHistoricalHead($head);
        $record = Record::verify($view, $index, $this->policy, $this->registry);
        $m = $record->fields;
        $value = match ($record->action) {
            'AddKey' => Wire::key($m['public-key']),
            'AddAuxData' => new AuxData($m['aux-type'], $m['aux-data'], $m['aux-id'], $m['actor']),
            default => throw new ClientException('Expected an enrollment record'),
        };
        $this->policy->checkFreshness($observations);
        return new HistoricalEnrollment($m['actor'], $this->policy->logUrl, $head, $root, $index, $value);
    }

    /**
     * @throws ClientException
     * @throws UnknownState
     */
    private function checkHistoricalHead(Head $head): void
    {
        $log = $this->policy->logUrl;
        $state = ReplayState::restore($log, $this->policy->store->load($log), $this->policy);
        $previous = $state->head();
        $pin = $this->policy->pinnedHead;
        if ($pin?->size === $head->size) {
            $head->checkPrevious($pin);
        }
        if ($head->size < $previous->size) {
            if (!$state->includes($head)) {
                throw new ClientException('Historical head conflicts with saved history');
            }
            $this->checkPin($state);
            return;
        }

        if ($previous->size === 0) {
            if ($pin === null) {
                return;
            }
            if ($pin->size === 0) {
                return;
            }
            if ($pin->size === $head->size) {
                return;
            }
        }
        if ($pin !== null) {
            if ($pin->size > $head->size) {
                throw new UnknownState('Cannot link historical head to a later pin');
            }
        }
        // Prove continuity on a temporary copy. Historical reads never advance the store.
        $this->extend($state, $head);
    }

    /**
     * @throws ClientException
     * @throws InputException
     * @throws NotImplementedException
     * @throws SodiumException
     */
    private function checkView(stdClass $view, Head $head, string $root): int
    {
        Wire::timestamp($view, 'created');
        if (property_exists($view, 'record-root')) {
            if ($view->{'record-root'} !== $root) {
                throw new ClientException('Unexpected history locator');
            }
        }
        if (isset($view->{'rewrapped-keys'})) {
            if (!$view->{'rewrapped-keys'} instanceof stdClass) {
                throw new ClientException('Invalid rewrapped keys');
            }
        }
        return $head->inclusion($view, $root);
    }

    private static function hasFullRecord(stdClass $row): bool
    {
        if (!isset($row->{'dir-signature'})) {
            return false;
        }
        if (!isset($row->{'dir-publickeyhash'})) {
            return false;
        }
        return property_exists($row, 'message');
    }

    /**
     * @throws ClientException
     * @throws InputException
     * @throws NotImplementedException
     * @throws SodiumException
     */
    private function historyRecord(stdClass $row, Head $head, string $root, int $index): stdClass
    {
        Wire::root($root);
        Wire::timestamp($row, 'created');
        Wire::field($row, 'encrypted-message');
        if (property_exists($row, 'record-root')) {
            if ($row->{'record-root'} !== $root) {
                throw new ClientException('Conflicting history locator');
            }
        }
        if (property_exists($row, 'entry')) {
            Wire::bytes(Wire::field($row, 'entry'), 2484);
        }
        if (property_exists($row, 'inclusion-proof')) {
            $prefix = new Head($index + 1, $root);
            if ($prefix->inclusion($row, $root) !== $index) {
                throw new ClientException('Incorrect history proof');
            }
        }
        if (property_exists($row, 'leaf-index')) {
            if (Wire::coordinate($row, 'leaf-index') !== $index) {
                throw new ClientException('Nonconsecutive history position');
            }
        }
        if (property_exists($row, 'tree-size')) {
            if (Wire::coordinate($row, 'tree-size') !== $index + 1) {
                throw new ClientException('Incorrect history prefix size');
            }
        }
        if (self::hasFullRecord($row)) {
            return $row;
        }

        $view = ($this->get)('history/view/' . rawurlencode($root), 'history/view');
        if ($this->checkView($view, $head, $root) !== $index) {
            throw new ClientException('Unexpected history view position');
        }
        foreach (['encrypted-message', 'created', 'dir-signature', 'dir-publickeyhash', 'entry'] as $name) {
            if (!property_exists($row, $name)) {
                continue;
            }
            if ($row->$name !== Wire::field($view, $name)) {
                throw new ClientException("History view disagrees with history page on $name");
            }
        }
        return $view;
    }

    /**
     * @throws ClientException
     * @throws InputException
     * @throws NotImplementedException
     * @throws SodiumException
     * @throws UnknownState
     */
    private function extend(ReplayState $state, Head $head): void
    {
        $cursor = $state->head();
        $head->checkPrevious($cursor);
        if ($head->size - $cursor->size > $this->policy->maxRecords) {
            throw new UnknownState('Replay exceeds the configured record limit');
        }
        while ($cursor->size < $head->size) {
            $page = ($this->get)('history/since/' . rawurlencode($cursor->root), 'history/since');
            Wire::timestamp($page, 'current-time');
            $rows = Wire::rows($page, 'records');
            if (!$rows) {
                throw new UnknownState('Incomplete history before selected head');
            }
            foreach ($rows as $row) {
                $root = Wire::field($row, 'merkle-root');
                $row = $this->historyRecord($row, $head, $root, $cursor->size);
                $record = Record::verify($row, $cursor->size, $this->policy, $this->registry);
                $state->append($record, $root, Wire::field($row, 'created'), $this->policy);
                $cursor = $state->head();
                if ($cursor->size === $head->size) {
                    break;
                }
            }
        }
        if (!$cursor->equals($head)) {
            throw new ClientException('Reconstructed history disagrees with the selected head');
        }
        $this->checkPin($state);
    }

    /**
     * @throws ClientException
     */
    private function checkPin(ReplayState $state): void
    {
        if ($this->policy->pinnedHead !== null) {
            if (!$state->includes($this->policy->pinnedHead)) {
                throw new ClientException('Reconstructed history excludes the pinned head');
            }
        }
    }

    /**
     * @throws ClientException
     */
    private static function checkDetail(stdClass $body, string $id, bool $aux): void
    {
        if (Wire::field($body, $aux ? 'aux-id' : 'key-id') !== $id) {
            throw new ClientException('Wrong identifier in detail response');
        }
        if (!property_exists($body, 'revoked')) {
            throw new ClientException('Missing revocation status in detail response');
        }
        if (!property_exists($body, 'revoke-root')) {
            throw new ClientException('Missing revocation root in detail response');
        }
        if ($body->revoked !== null) {
            throw new ClientException('Revoked item in detail response');
        }
        if ($body->{'revoke-root'} !== null) {
            throw new ClientException('Unexpected revocation root in detail response');
        }
        if ($aux) {
            Wire::field($body, 'aux-data');
        }
    }

    /**
     * @param array{index: int, root: string, entry: string, created: string, ...} $enrolled
     *
     * @throws ClientException
     */
    private static function checkEnrollment(stdClass $row, array $enrolled, int $index, string $root): void
    {
        if ($enrolled['index'] !== $index) {
            throw new ClientException('Enrollment index mismatch');
        }
        if ($enrolled['root'] !== $root) {
            throw new ClientException('Enrollment root mismatch');
        }
        if ($enrolled['created'] !== $row->created) {
            throw new ClientException('Enrollment time mismatch');
        }
        $entry = Wire::bytes(Wire::field($row, 'entry'), 2484);
        if ($enrolled['entry'] !== hash('sha256', $entry)) {
            throw new ClientException('Enrollment entry mismatch');
        }
    }

    /**
     * @return array{Head, list<stdClass>}
     *
     * @throws ClientException
     */
    private function fetchRows(string $actor, bool $aux, ?string $id): array
    {
        $path = 'actor/' . rawurlencode($actor) . '/';
        if ($id === null) {
            $path .= $aux ? 'auxiliary' : 'keys';
            $context = $aux ? 'actor/aux-info' : 'actor/get-keys';
        } elseif ($aux) {
            Wire::normalizeAuxId($id);
            $path .= 'auxiliary/' . rawurlencode($id);
            $context = 'actor/get-aux';
        } else {
            Wire::bytes($id, 32);
            $path .= 'key/' . rawurlencode($id);
            $context = 'actor/key-info';
        }
        $body = ($this->get)($path, $context);
        if (Wire::field($body, 'actor-id') !== $actor) {
            throw new ClientException('Wrong Actor for lookup');
        }
        $head = Head::parse($body);
        if ($id === null) {
            return [$head, Wire::rows($body, $aux ? 'auxiliary' : 'public-keys')];
        }
        self::checkDetail($body, $id, $aux);
        return [$head, [$body]];
    }

    /**
     * @return ($aux is true ? ActiveSet<VerifiedAuxData> : ActiveSet<VerifiedPublicKey>)
     *
     * @throws ClientException
     * @throws InputException
     * @throws JsonException
     * @throws NotImplementedException
     * @throws SodiumException
     * @throws UnknownState
     */
    public function lookup(string $actor, bool $aux, ?string $filter = null, ?string $id = null): ActiveSet
    {
        $log = $this->policy->logUrl;
        [$head, $rows] = $this->fetchRows($actor, $aux, $id);
        $previous = $this->policy->store->load($log);
        $state = ReplayState::restore($log, $previous, $this->policy);
        $head->checkPrevious($state->head());
        $observations = $this->observations($head);
        $this->extend($state, $head);
        $remaining = $state->active($actor, $aux);
        $keys = [];
        $auxiliary = [];
        $ids = [];
        foreach ($rows as $row) {
            $root = Wire::field($row, 'record-root');
            $index = $head->inclusion($row, $root);
            Wire::timestamp($row, 'created');
            $hint = Wire::field($row, $aux ? 'aux-id' : 'key-id');
            if (!$aux) {
                Wire::bytes($hint, 32);
            }
            if (isset($ids[$hint])) {
                throw new ClientException('Duplicate lookup identifier');
            }
            if (property_exists($row, 'actor-id')) {
                if ($row->{'actor-id'} !== $actor) {
                    throw new ClientException('Wrong Actor in lookup row');
                }
            }
            if (isset($row->revoked)) {
                throw new ClientException('Revoked item in active list');
            }
            if (isset($row->{'revoke-root'})) {
                throw new ClientException('Unexpected revocation root in active list');
            }
            $ids[$hint] = true;
            if ($aux) {
                $publicKey = null;
                $identity = Wire::normalizeAuxId($hint);
            } else {
                $publicKey = Wire::key(Wire::field($row, 'public-key'));
                $identity = $publicKey->toString();
            }
            $enrolled = $remaining[$identity] ?? null;
            if ($enrolled === null) {
                throw new ClientException('Lookup item is absent from the verified active state');
            }
            self::checkEnrollment($row, $enrolled, $index, $root);
            unset($remaining[$identity]);
            if ($publicKey !== null) {
                $publicKey->setMetadata(['key-id' => $hint, 'created' => $row->created]);
                $keys[] = new VerifiedPublicKey(
                    publicKey: $publicKey,
                    merkleRoot: $head->root,
                    leafIndex: $index,
                    actor: $actor,
                    logUrl: $log,
                    treeSize: $head->size,
                    recordRoot: $root,
                    enrolledBy: $enrolled['original'],
                );
                continue;
            }

            if (!isset($enrolled['data'])) {
                throw new UnknownState('Missing saved auxiliary disclosure');
            }
            $type = Wire::field($row, 'aux-type');
            if ($type !== $enrolled['type']) {
                throw new ClientException('Auxiliary type mismatch');
            }
            $data = $enrolled['data'];
            if (property_exists($row, 'aux-data')) {
                if ($row->{'aux-data'} !== $data) {
                    throw new ClientException('Auxiliary disclosure mismatch');
                }
            }
            if ($identity !== Wire::auxId($type, $data)) {
                throw new ClientException('Auxiliary identifier mismatch');
            }
            $auxiliary[] = new VerifiedAuxData(
                auxData: new AuxData($type, $data, $hint, $actor),
                merkleRoot: $head->root,
                leafIndex: $index,
                actor: $actor,
                logUrl: $log,
                treeSize: $head->size,
                recordRoot: $root,
                enrolledBy: $enrolled['original'],
            );
        }
        if ($id === null) {
            if ($remaining) {
                throw new ClientException('Directory omitted active mappings');
            }
        }
        if ($filter !== null) {
            $auxiliary = array_values(array_filter($auxiliary, static fn ($v) => $v->auxData->type === $filter));
        }
        // Full replay may take longer than the observation lifetime.
        $this->policy->checkFreshness($observations);
        $this->policy->store->save($log, $previous, $state->export($observations, $this->policy));
        if ($aux) {
            return new ActiveSet($actor, $log, $head, $auxiliary, $filter);
        }
        return new ActiveSet($actor, $log, $head, $keys);
    }
}

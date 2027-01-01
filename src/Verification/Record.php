<?php
declare(strict_types=1);
namespace FediE2EE\PKD\Verification;

use FediE2EE\PKD\Crypto\AttributeEncryption\Version1;
use FediE2EE\PKD\Crypto\Protocol\{
    CanonicalJson,
    HistoricalRecord,
    LogEntry,
    ProtocolPayload
};
use FediE2EE\PKD\Crypto\Exceptions\{
    BundleException,
    CryptoException,
    InputException,
    JsonException,
    NotImplementedException
};
use FediE2EE\PKD\Exceptions\{
    ClientException,
    UnknownState
};
use FediE2EE\PKD\Extensions\{
    ExtensionException,
    Registry
};
use JsonException as BaseJsonException;
use ParagonIE\PQCrypto\Exception\MLDSAInternalException;
use SodiumException;
use stdClass;
use function array_diff, array_diff_key, array_keys, in_array, property_exists;

final readonly class Record
{
    /** @param array<string, string> $fields */
    private function __construct(
        public string $entry,
        public string $action,
        public string $recent,
        public string $signature,
        public string $input,
        public array $fields,
    ) {}

    /**
     * @throws BaseJsonException
     * @throws BundleException
     * @throws ClientException
     * @throws CryptoException
     * @throws InputException
     * @throws JsonException
     * @throws MLDSAInternalException
     * @throws NotImplementedException
     * @throws SodiumException
     * @throws UnknownState
     */
    public static function verify(stdClass $row, int $index, Policy $policy, Registry $registry): self
    {
        $json = Wire::field($row, 'encrypted-message');
        $record = CanonicalJson::object($json);
        if (CanonicalJson::encode($record) !== ProtocolPayload::canonicalRecord($json)) {
            throw new ClientException('Unexpected fields in committed record');
        }
        Wire::bytes(Wire::field($row, 'dir-publickeyhash'), 32);
        Wire::bytes(Wire::field($row, 'dir-signature'), 2420);
        $entry = HistoricalRecord::fromArray((array) $row)->serializeForMerkle();
        if (!LogEntry::decode($entry)->verifyDirectory($policy->keyAt($index))) {
            throw new ClientException('Invalid directory signature or key hash');
        }
        $action = Wire::field($record, 'action');
        if ($action === 'RevokeKeyThirdParty') {
            return new self($entry, $action, '', '', '', [
                'revocation-token' => Wire::field($record, 'revocation-token'),
            ]);
        }
        $message = Wire::objectField($record, 'message');
        Wire::timestamp($message, 'time');
        $recent = $action === 'Checkpoint' ? '' : Wire::field($record, 'recent-merkle-root');
        $signature = Wire::bytes(Wire::field($record, 'signature'), 2420);
        $input = ProtocolPayload::ordinaryInput($action, $message, $recent);
        if ($action === 'Checkpoint') {
            $fields = self::schema($message, [
                'from-directory', 'from-root', 'from-public-key', 'to-directory', 'to-validated-root',
            ]);
            return new self($entry, $action, '', $signature, $input, $fields);
        }
        Wire::root($recent);
        $fields = self::disclose($record, $row->message ?? null, $registry);
        return new self($entry, $action, $recent, $signature, $input, $fields);
    }

    /**
     * @param list<string> $required
     * @param list<string> $optional
     * @return array<string, string>
     *
     * @throws ClientException
     */
    private static function schema(stdClass $message, array $required, array $optional = []): array
    {
        $required[] = 'time';
        $names = array_keys((array) $message);
        if (array_diff($required, $names)) {
            throw new ClientException('Missing required action fields');
        }
        if (array_diff($names, $required, $optional)) {
            throw new ClientException('Unexpected action fields');
        }
        $values = [];
        foreach ([...$required, ...$optional] as $name) {
            if (property_exists($message, $name)) {
                $values[$name] = Wire::field($message, $name);
            }
        }
        return $values;
    }

    /**
     * @return array<string, string>
     *
     * @throws ClientException
     * @throws SodiumException
     * @throws UnknownState
     */
    private static function disclose(stdClass $record, mixed $plain, Registry $registry): array
    {
        $message = Wire::objectField($record, 'message');
        $encrypted = match ($record->action) {
            'AddKey', 'RevokeKey' => ['actor', 'public-key'],
            'MoveIdentity' => ['old-actor', 'new-actor'],
            'Fireproof', 'UndoFireproof' => ['actor'],
            'BurnDown' => ['actor', 'operator'],
            'AddAuxData' => ['actor', 'aux-data'],
            'RevokeAuxData' => property_exists($message, 'aux-data') ? ['actor', 'aux-data'] : ['actor'],
            default => throw new ClientException('Unknown action'),
        };
        $aux = in_array($record->action, ['AddAuxData', 'RevokeAuxData'], true);
        $committed = self::schema($message, $aux ? [...$encrypted, 'aux-type'] : $encrypted, $aux ? ['aux-id'] : []);
        if ($plain === null) {
            throw new UnknownState('Missing historical plaintext');
        }
        if (!$plain instanceof stdClass) {
            throw new ClientException('Invalid disclosure');
        }
        foreach (['action', '!pkd-context', 'recent-merkle-root', 'signature'] as $name) {
            if (!property_exists($plain, $name)) {
                continue;
            }
            if ($plain->$name !== $record->$name) {
                throw new ClientException("Contradictory disclosure $name");
            }
        }
        $disclosed = Wire::objectField($plain, 'message');
        if (array_diff_key((array) $disclosed, $committed)) {
            throw new ClientException('Unexpected disclosed attributes');
        }
        $fields = [];
        $recent = Wire::field($record, 'recent-merkle-root');
        foreach ($committed as $name => $ciphertext) {
            if (!isset($disclosed->$name)) {
                throw new UnknownState('Missing disclosed attribute ' . $name);
            }
            $value = Wire::field($disclosed, $name);
            $fields[$name] = $value;
            if (!in_array($name, $encrypted, true)) {
                if ($value !== $ciphertext) {
                    throw new ClientException('Clear signed field mismatch');
                }
                continue;
            }
            if (!(new Version1())->verifyCommitment(
                $name,
                $value,
                $recent,
                Wire::bytes($ciphertext)
            )) {
                throw new ClientException('Plaintext commitment mismatch for ' . $name);
            }
        }
        foreach (['actor', 'old-actor', 'new-actor', 'operator'] as $name) {
            if (isset($fields[$name])) {
                Wire::https($fields[$name]);
            }
        }
        if (isset($fields['public-key'])) {
            $fields['public-key'] = Wire::key($fields['public-key'])->toString();
        }
        if ($aux) {
            $type = $fields['aux-type'];
            if (isset($fields['aux-id'])) {
                $fields['aux-id'] = Wire::normalizeAuxId($fields['aux-id']);
            }
            if (isset($fields['aux-data'])) {
                $id = Wire::auxId($type, $fields['aux-data']);
                if (($fields['aux-id'] ?? $id) !== $id) {
                    throw new ClientException('Auxiliary identifier mismatch');
                }
                $fields['aux-id'] = $id;
            }
            Wire::bytes(Wire::field((object) $fields, 'aux-id'), 32);
            if ($record->action === 'AddAuxData') {
                try {
                    $extension = $registry->lookup($type);
                } catch (ExtensionException $e) {
                    throw new UnknownState('Unsupported historical extension', 0, $e);
                }
                if ($extension->getAuxDataType() !== $type) {
                    throw new ClientException('Unexpected auxiliary type');
                }
                if (!$extension->isValid($fields['aux-data'])) {
                    throw new ClientException('Invalid auxiliary enrollment');
                }
            }
        }
        return $fields;
    }
}

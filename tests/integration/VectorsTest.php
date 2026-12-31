<?php
declare(strict_types=1);
namespace FediE2EE\PKD\IntegrationTests;

use FediE2EE\PKD\Crypto\Exceptions\CryptoException;
use FediE2EE\PKD\Crypto\Merkle\{
    InclusionProof,
    Tree
};
use FediE2EE\PKD\Crypto\Protocol\{
    Bundle,
    Cosignature,
    LogEntry,
    Parser,
    ProtocolPayload
};
use FediE2EE\PKD\Crypto\{
    PublicKey,
    SecretKey
};
use FediE2EE\PKD\Exceptions\ClientException;
use FediE2EE\PKD\Extensions\{
    ExtensionInterface,
    Registry
};
use FediE2EE\PKD\ReadOnlyClient;
use FediE2EE\PKD\Verification\{
    Policy,
    Record,
    ReplayState,
    StateStore,
    Wire
};
use JsonException;
use ParagonIE\ConstantTime\Base64UrlSafe;
use ParagonIE\HPKE\Factory;
use ParagonIE\HPKE\KEM\PQKEM\{
    Algorithm,
    DecapsKey,
    EncapsKey
};
use PHPUnit\Framework\Attributes\{
    CoversClass,
    DataProvider,
    Group
};
use PHPUnit\Framework\TestCase;
use RuntimeException;
use SodiumException;
use Throwable;
use function array_column,
    array_keys,
    array_map,
    count,
    file_get_contents,
    hash,
    in_array,
    json_decode,
    json_encode,
    str_replace,
    str_starts_with,
    strlen,
    substr,
    sys_get_temp_dir;

/**
 * Test vector-based tests for PKD client.
 *
 * These tests verify the client can properly fetch and interpret data
 * that a PKD server would serve after processing the test vector steps.
 */
#[CoversClass(ReadOnlyClient::class)]
#[CoversClass(Record::class)]
#[CoversClass(ReplayState::class)]
#[Group('integration')]
#[Group('test-vectors')]
class VectorsTest extends TestCase
{
    // pkd-server-php@c853c4ed511c72603178efe81c1705409659d2a0, tests/TestVectors/test-vectors.json
    private const TEST_VECTORS_SHA256 = '2b697a995f301e748e3dd410e74725591960c179a99cc69f019fb4be3046d3d8';
    private const TEST_VECTORS_PATH = __DIR__ . '/../TestVectors/test-vectors.json';

    /** @var array<string, mixed>|null */
    private static ?array $vectors = null;

    /**
     * @throws JsonException
     */
    private static function loadVectors(): array
    {
        if (self::$vectors !== null) {
            return self::$vectors;
        }

        $raw = file_get_contents(self::TEST_VECTORS_PATH);
        if ($raw === false) {
            throw new RuntimeException('Failed to read test vectors');
        }
        if (hash('sha256', str_replace("\r\n", "\n", $raw)) !== self::TEST_VECTORS_SHA256) {
            throw new RuntimeException('Unexpected PKD test vector digest');
        }
        self::$vectors = json_decode(
            $raw,
            true,
            512,
            JSON_THROW_ON_ERROR
        );
        return self::$vectors;
    }

    private static function decodeLeaves(array $encoded): array
    {
        return array_map(
            fn (string $l) => Base64UrlSafe::decodeNoPadding($l),
            $encoded
        );
    }

    /**
     * @return PublicKey[]
     * @throws CryptoException
     */
    private static function peerPublicKeys(array $tc): array
    {
        $keys = [];
        foreach ($tc['identities'] as $actorUrl => $material) {
            if (!str_starts_with($actorUrl, 'directory:')) {
                continue;
            }
            $pkBytes = Base64UrlSafe::decodeNoPadding(
                $material['mldsa44']['public-key']
            );
            $keys[substr($actorUrl, strlen('directory:'))] = new PublicKey($pkBytes, 'mldsa44');
        }
        return $keys;
    }

    /**
     * @throws JsonException
     */
    public static function provideTestCases(): iterable
    {
        $vecs = self::loadVectors();
        foreach ($vecs['test-cases'] as $tc) {
            yield $tc['name'] => [$tc];
        }
    }

    /**
     * @throws JsonException
     */
    public static function provideNonEmptyTreeCases(): iterable
    {
        $vecs = self::loadVectors();
        foreach ($vecs['test-cases'] as $tc) {
            $leafCount = $tc['final-mapping']['merkle-tree']['leaf-count'];
            if ($leafCount > 0) {
                yield $tc['name'] => [$tc];
            }
        }
    }

    /**
     * @throws JsonException
     */
    public static function provideStepsForSignature(): iterable
    {
        $vecs = self::loadVectors();
        foreach ($vecs['test-cases'] as $tc) {
            foreach ($tc['steps'] as $i => $step) {
                yield "{$tc['name']}:step-{$i}" => [
                    $tc, $i, $step,
                ];
            }
        }
    }

    /**
     * @throws CryptoException
     * @throws SodiumException
     */
    #[DataProvider('provideTestCases')]
    public function testMerkleTreeRootFromLeaves(array $tc): void
    {
        $mt = $tc['final-mapping']['merkle-tree'];
        $leaves = self::decodeLeaves($mt['leaves']);

        $this->assertCount(
            $mt['leaf-count'],
            $leaves,
            "Leaf count mismatch in {$tc['name']}"
        );

        if ($mt['leaf-count'] === 0) {
            $this->assertSame(
                Wire::EMPTY,
                $mt['root'],
                "Empty tree root mismatch in {$tc['name']}"
            );
            return;
        }

        $tree = new Tree($leaves, 'sha256');
        $this->assertSame(
            $mt['root'],
            $tree->getEncodedRoot(),
            "Merkle root mismatch in {$tc['name']}"
        );
    }

    /**
     * @throws Throwable
     */
    #[DataProvider('provideTestCases')]
    public function testIncrementalMerkleRootChain(array $tc): void
    {
        $key = new PublicKey(Base64UrlSafe::decodeNoPadding($tc['server-keys']['sign-public-key']), 'mldsa44');
        $policy = new Policy(
            'https://pkd-b.example.com',
            [$key],
            ['W' => PublicKey::fromString(self::loadVectors()['signature-fixtures']['public-key'])],
            1,
            new StateStore(sys_get_temp_dir()),
            peers: self::peerPublicKeys($tc)
        );
        $registry = new Registry();
        $extension = $this->createStub(ExtensionInterface::class);
        $extension->method('getAuxDataType')->willReturn('test');
        $extension->method('isValid')->willReturn(true);
        $registry->addAuxDataType($extension);
        $state = ReplayState::restore($policy->logUrl, null, $policy);

        foreach ($tc['steps'] as $i => $step) {
            $head = $state->head();
            $this->assertSame($step['merkle-root-before'], $head->root, "Root before step {$i}");
            $json = $step['signed-message'] ?: $step['protocol-message'];
            $entry = LogEntry::fromEncoded($step['merkle-leaf']);
            $row = (object) [
                'encrypted-message' => ProtocolPayload::canonicalRecord($json),
                'entry' => $step['merkle-leaf'],
                'dir-signature' => Base64UrlSafe::encodeUnpadded($entry->signature),
                'dir-publickeyhash' => Base64UrlSafe::encodeUnpadded($entry->keyHash),
            ];
            $bundle = Bundle::fromJson($json);
            // Preserve the committed spelling of each attribute, including the public key prefix.
            $fields = $bundle->getMessage();
            $plain = $bundle->getSymmetricKeys()->decryptFields(
                $fields,
                $bundle->getRecentMerkleRoot(),
                array_keys($fields)
            );
            $row->message = (object) ['message' => (object) $plain];
            $record = Record::verify($row, $head->size, $policy, $registry);
            $created = $fields['time'] ?? '0';
            // A rejected transition can leave a partially updated actor in the attempted replay.
            $candidate = clone $state;
            try {
                $candidate->append($record, $step['merkle-root-after'], $created, $policy);
                $state = $candidate;
                $this->assertFalse($step['expect-fail'], $step['description']);
            } catch (ClientException $e) {
                $this->assertTrue($step['expect-fail'], $e->getMessage());
                $this->assertSame($head->size, $candidate->head()->size);
            }
            $this->assertSame($step['merkle-root-after'], $state->head()->root, "Root after step {$i}");
        }

        $expected = $tc['final-mapping'];
        $saved = json_decode($state->export([], $policy), true, flags: JSON_THROW_ON_ERROR);
        $this->assertSame($expected['merkle-tree']['root'], $saved['root']);
        $this->assertSame($expected['merkle-tree']['leaf-count'], $saved['size']);
        $normalize = static fn (string $key): string => Wire::key($key)->toString();
        $this->assertEqualsCanonicalizing(
            array_map($normalize, $expected['globally-revoked-keys']),
            array_keys($saved['global'])
        );
        $this->assertEqualsCanonicalizing(array_keys($expected['actors']), array_keys($saved['actors']));
        foreach ($expected['actors'] as $actor => $fields) {
            $this->assertSame($fields['fireproof'], $saved['actors'][$actor]['fireproof']);
            $this->assertEqualsCanonicalizing(
                array_map($normalize, array_column($fields['public-keys'], 'public-key')),
                array_keys($state->active($actor, false))
            );
            $aux = [];
            foreach ($state->active($actor, true) as $id => $row) {
                $this->assertSame(Wire::auxId($row['type'], $row['data']), $id);
                $aux[] = ['aux-type' => $row['type'], 'aux-data' => $row['data']];
            }
            $this->assertEqualsCanonicalizing($fields['aux-data'], $aux);
        }
    }

    /**
     * @throws Throwable
     */
    #[DataProvider('provideNonEmptyTreeCases')]
    public function testInclusionProofVerification(array $tc): void
    {
        $mt = $tc['final-mapping']['merkle-tree'];
        $leaves = self::decodeLeaves($mt['leaves']);
        $tree = new Tree($leaves, 'sha256');
        $root = $tree->getEncodedRoot();
        $treeSize = $tree->getSize();

        $serverKey = SecretKey::generate();
        $client = new ReadOnlyClient(
            'http://pkd.test',
            $serverKey->getPublicKey()
        );

        foreach ($leaves as $idx => $leaf) {
            $proof = $tree->getInclusionProof($leaf);

            $this->assertTrue(
                $client->verifyInclusionProof(
                    'sha256',
                    $root,
                    $leaf,
                    $proof,
                    $treeSize
                ),
                "Inclusion proof failed for leaf {$idx}"
                . " in {$tc['name']}"
            );

            // Verify wrong leaf fails
            $this->assertFalse(
                $client->verifyInclusionProof(
                    'sha256',
                    $root,
                    'wrong-leaf-' . $idx,
                    $proof,
                    $treeSize
                ),
                "Wrong leaf should fail for leaf {$idx}"
                . " in {$tc['name']}"
            );
        }
    }

    /**
     * Third-party revocations carry a token in the protocol message instead of a signed bundle.
     *
     * @throws Throwable
     */
    #[DataProvider('provideStepsForSignature')]
    public function testSignedMessageParsesAsBundle(
        array $tc,
        int $stepIdx,
        array $step,
    ): void {
        $bundle = Bundle::fromJson($step['signed-message'] ?: $step['protocol-message']);
        if ($bundle->getAction() === 'RevokeKeyThirdParty') {
            $this->assertSame('', $step['signed-message']);
            $this->assertNotEmpty($bundle->getRevocationToken());
            return;
        }
        $this->assertNotEmpty(
            $bundle->getAction(),
            "Empty action at step {$stepIdx} in {$tc['name']}"
        );
        $this->assertNotEmpty(
            $bundle->getSignature(),
            "Empty signature at step {$stepIdx} in {$tc['name']}"
        );
    }

    /**
     * @throws Throwable
     */
    public function testSavedSignatureContexts(): void
    {
        $fixtures = self::loadVectors()['signature-fixtures'];
        $key = PublicKey::fromString($fixtures['public-key']);
        $head = Cosignature::verifyCosignature($key, $fixtures['cosign']['cosigned']);
        $this->assertSame(Wire::EMPTY, $head['merkle-root']);
        $this->assertTrue(ProtocolPayload::verifyTotp(json_encode($fixtures['totp-disenroll']), $key));
    }

    /**
     * Verify that the step merkle-leaves (for accepted steps) match
     * the final-mapping tree leaves in order.
     */
    #[DataProvider('provideTestCases')]
    public function testStepLeavesMatchFinalTree(array $tc): void
    {
        $mt = $tc['final-mapping']['merkle-tree'];
        $finalLeaves = self::decodeLeaves($mt['leaves']);
        $leafIdx = 0;

        foreach ($tc['steps'] as $i => $step) {
            if ($step['expect-fail'] ?? false) {
                continue;
            }
            $stepLeaf = Base64UrlSafe::decodeNoPadding($step['merkle-leaf']);
            $this->assertArrayHasKey(
                $leafIdx,
                $finalLeaves,
                "More accepted steps than final leaves at"
                . " step {$i} in {$tc['name']}"
            );
            $this->assertSame(
                $finalLeaves[$leafIdx],
                $stepLeaf,
                "Leaf mismatch: step {$i} != final leaf"
                . " {$leafIdx} in {$tc['name']}"
            );
            $leafIdx++;
        }

        $this->assertSame(
            count($finalLeaves),
            $leafIdx,
            "Accepted step count != final leaf count"
            . " in {$tc['name']}"
        );
    }

    /**
     * @throws Throwable
     */
    #[DataProvider('provideTestCases')]
    public function testMerkleRootFormat(array $tc): void
    {
        $roots = [$tc['final-mapping']['merkle-tree']['root']];
        foreach ($tc['steps'] as $step) {
            $roots[] = $step['merkle-root-before'];
            $roots[] = $step['merkle-root-after'];
        }

        foreach ($roots as $root) {
            $this->assertStringStartsWith(
                'pkd-mr-v1:',
                $root,
                "Missing prefix in {$tc['name']}"
            );
            $encoded = substr($root, strlen('pkd-mr-v1:'));
            $decoded = Base64UrlSafe::decodeNoPadding($encoded);
            $this->assertSame(
                32,
                strlen($decoded),
                "Root not 32 bytes in {$tc['name']}: "
                . "{$root}"
            );
        }
    }

    /**
     * @throws Throwable
     */
    #[DataProvider('provideStepsForSignature')]
    public function testHpkeWrappedMessageDecryption(
        array $tc,
        int $stepIdx,
        array $step,
    ): void {
        $hpkeWrapped = $step['hpke-wrapped-message'] ?? '';
        $action = json_decode($step['protocol-message'], true, flags: JSON_THROW_ON_ERROR)['action'];
        if (in_array($action, ['BurnDown', 'Checkpoint', 'RevokeKeyThirdParty'], true)) {
            $this->assertSame('', $hpkeWrapped, "Unexpected encrypted message at step {$stepIdx}");
            return;
        }
        $this->assertNotSame('', $hpkeWrapped, "Missing encrypted message at step {$stepIdx}");

        $parser = new Parser();
        $hpkeDecapsKeyBytes = Base64UrlSafe::decodeNoPadding(
            $tc['server-keys']['hpke-decaps-key']
        );
        $hpkeEncapsKeyBytes = Base64UrlSafe::decodeNoPadding(
            $tc['server-keys']['hpke-encaps-key']
        );

        $hpke = Factory::init('X-Wing, HKDF-SHA256, ChaCha20Poly1305');

        $algorithm = Algorithm::XWing;
        $decapsKey = new DecapsKey(
            $algorithm,
            $hpkeDecapsKeyBytes
        );
        $encapsKey = new EncapsKey(
            $algorithm,
            $hpkeEncapsKeyBytes
        );

        $decryptedBundle = $parser->hpkeDecrypt(
            $hpkeWrapped,
            $decapsKey,
            $encapsKey,
            $hpke
        );

        $signedBundle = Bundle::fromJson($step['signed-message']);

        $this->assertSame(
            $signedBundle->getAction(),
            $decryptedBundle->getAction(),
            "Action mismatch after HPKE decrypt at"
            . " step {$stepIdx} in {$tc['name']}"
        );
        $this->assertSame(
            $signedBundle->getSignature(),
            $decryptedBundle->getSignature(),
            "Signature mismatch after HPKE decrypt at"
            . " step {$stepIdx} in {$tc['name']}"
        );
        $this->assertSame(
            $signedBundle->getRecentMerkleRoot(),
            $decryptedBundle->getRecentMerkleRoot(),
            "Merkle root mismatch after HPKE decrypt at"
            . " step {$stepIdx} in {$tc['name']}"
        );
    }

    /**
     * @throws Throwable
     */
    public function testCanonicalRecordsAndThreeLeafRawEntryTree(): void
    {
        $fixture = json_decode(
            file_get_contents(__DIR__ . '/../TestVectors/v1.json'),
            true,
            flags: JSON_THROW_ON_ERROR
        );
        $key = new PublicKey(Base64UrlSafe::decodeNoPadding($fixture['log-key']), 'mldsa44');
        $client = new ReadOnlyClient('https://pkd.test', $key);
        foreach ($fixture['records'] as $index => $record) {
            $entry = LogEntry::fromEncoded($record['entry']);
            $this->assertTrue($entry->verify($key, $record['message']));
            $proof = InclusionProof::fromV1Fields((string) $index, $fixture['paths'][$index]);
            $this->assertTrue(
                $client->verifyInclusionProof(
                    'sha256',
                    $fixture['root'],
                    $entry->encode(),
                    $proof,
                    3
                )
            );
        }
        $this->assertCount(1, $fixture['paths'][2]);
    }

    /**
     * @throws Throwable
     */
    public function testVectorVersion(): void
    {
        $vecs = self::loadVectors();
        $this->assertSame('0.9.0', $vecs['version']);
    }

    /**
     * @throws Throwable
     */
    public function testVectorHasTestCases(): void
    {
        $vecs = self::loadVectors();
        $this->assertCount(15, $vecs['test-cases']);
        $accepted = $rejected = 0;
        foreach ($vecs['test-cases'] as $case) {
            foreach ($case['steps'] as $step) {
                if ($step['expect-fail']) {
                    ++$rejected;
                } else {
                    ++$accepted;
                }
            }
        }
        $this->assertSame(39, $accepted);
        $this->assertSame(10, $rejected);
    }
}

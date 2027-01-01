<?php
declare(strict_types=1);
namespace FediE2EE\PKD\Tests\Features;

use FediE2EE\PKD\Crypto\{
    HttpSignature,
    SecretKey
};
use FediE2EE\PKD\Crypto\Merkle\{
    InclusionProof,
    Tree
};
use FediE2EE\PKD\Exceptions\{
    ClientException,
    UnknownState
};
use FediE2EE\PKD\Extensions\{
    ExtensionInterface,
    Registry
};
use FediE2EE\PKD\ReadOnlyClient;
use FediE2EE\PKD\Tests\{
    Directory,
    TestHelper
};
use FediE2EE\PKD\Values\{
    AuxData,
    VerifiedAuxData,
    VerifiedPublicKey
};
use FediE2EE\PKD\Verification\{
    Head,
    Policy,
    Wire
};
use GuzzleHttp\{
    Client as HttpClient,
    Handler\MockHandler,
    HandlerStack,
    Psr7\Utils
};
use ParagonIE\ConstantTime\Base64UrlSafe;
use PHPUnit\Framework\Attributes\{
    CoversClass,
    DataProvider,
    Group
};
use PHPUnit\Framework\TestCase;
use Throwable;
use function array_merge,
    array_slice,
    ceil,
    hash,
    intdiv,
    json_encode,
    key,
    random_bytes,
    rtrim,
    str_repeat,
    strlen,
    strtolower,
    substr,
    time;

#[CoversClass(ReadOnlyClient::class)]
#[CoversClass(VerifiedAuxData::class)]
#[CoversClass(VerifiedPublicKey::class)]
#[CoversClass(AuxData::class)]
#[Group('unit')]
class VerifyTraitTest extends TestCase
{
    private SecretKey $serverKey;

    /**
     * @throws Throwable
     */
    protected function setUp(): void
    {
        $this->serverKey = SecretKey::generate();
    }

    private function createMockClient(array $responses): HttpClient
    {
        $mock = new MockHandler($responses);
        $handlerStack = HandlerStack::create($mock);
        return new HttpClient(['handler' => $handlerStack]);
    }

    /**
     * @throws Throwable
     */
    public function testVerifyInclusionProofWithValidProof(): void
    {
        $serverPk = $this->serverKey->getPublicKey();
        $client = new ReadOnlyClient('http://pkd.test', $serverPk);

        // Build a simple tree with known leaves
        $leaves = ['leaf1', 'leaf2', 'leaf3', 'leaf4'];
        $tree = new Tree($leaves, 'sha256');
        $merkleRoot = $tree->getEncodedRoot();

        // Generate proof for first leaf
        $proof = $tree->getInclusionProof('leaf1');

        // Verify the proof
        $result = $client->verifyInclusionProof(
            'sha256',
            $merkleRoot,
            'leaf1',
            $proof,
            $tree->getSize()
        );

        $this->assertTrue($result);
    }

    /**
     * @throws Throwable
     */
    public function testVerifyInclusionProofWithInvalidLeaf(): void
    {
        $serverPk = $this->serverKey->getPublicKey();
        $client = new ReadOnlyClient('http://pkd.test', $serverPk);

        // Build a tree
        $leaves = ['leaf1', 'leaf2', 'leaf3', 'leaf4'];
        $tree = new Tree($leaves, 'sha256');
        $merkleRoot = $tree->getEncodedRoot();

        // Generate proof for first leaf but try to verify with wrong leaf
        $proof = $tree->getInclusionProof('leaf1');

        // Verify with wrong leaf data - should fail
        $result = $client->verifyInclusionProof(
            'sha256',
            $merkleRoot,
            'wrong-leaf',
            $proof,
            $tree->getSize()
        );

        $this->assertFalse($result);
    }

    /**
     * @throws Throwable
     */
    public function testVerifyInclusionProofWithInvalidRoot(): void
    {
        $serverPk = $this->serverKey->getPublicKey();
        $client = new ReadOnlyClient('http://pkd.test', $serverPk);

        // Build a tree
        $leaves = ['leaf1', 'leaf2', 'leaf3', 'leaf4'];
        $tree = new Tree($leaves, 'sha256');

        // Use a different (wrong) root
        $wrongRoot = 'pkd-mr-v1:' . Base64UrlSafe::encodeUnpadded(random_bytes(32));

        $proof = $tree->getInclusionProof('leaf1');

        $result = $client->verifyInclusionProof(
            'sha256',
            $wrongRoot,
            'leaf1',
            $proof,
            $tree->getSize()
        );

        $this->assertFalse($result);
    }

    /**
     * @throws Throwable
     */
    public function testVerifyInclusionProofWithIndexOutOfBounds(): void
    {
        $serverPk = $this->serverKey->getPublicKey();
        $client = new ReadOnlyClient('http://pkd.test', $serverPk);

        $leaves = ['leaf1', 'leaf2'];
        $tree = new Tree($leaves, 'sha256');
        $merkleRoot = $tree->getEncodedRoot();

        // Create a proof with an invalid index
        $proof = new InclusionProof(10, []); // Index 10 is out of bounds for 2 leaves

        $result = $client->verifyInclusionProof(
            'sha256',
            $merkleRoot,
            'leaf1',
            $proof,
            $tree->getSize()
        );

        $this->assertFalse($result);
    }

    /**
     * @throws Throwable
     */
    public function testVerifyInclusionProofWithIndexAtBoundary(): void
    {
        $serverPk = $this->serverKey->getPublicKey();
        $client = new ReadOnlyClient('http://pkd.test', $serverPk);

        $leaves = ['leaf1', 'leaf2', 'leaf3'];
        $tree = new Tree($leaves, 'sha256');
        $merkleRoot = $tree->getEncodedRoot();

        // Index == treeSize should fail (>= check)
        $proof = new InclusionProof($tree->getSize(), []);
        $result = $client->verifyInclusionProof(
            'sha256',
            $merkleRoot,
            'leaf1',
            $proof,
            $tree->getSize()
        );
        $this->assertFalse($result);

        // Index == treeSize - 1 with a real proof should succeed
        $proof = $tree->getInclusionProof('leaf3');
        $result = $client->verifyInclusionProof(
            'sha256',
            $merkleRoot,
            'leaf3',
            $proof,
            $tree->getSize()
        );
        $this->assertTrue($result);
    }

    /**
     * @throws Throwable
     */
    public function testVerifyInclusionProofNonPowerOfTwoSizes(): void
    {
        $serverPk = $this->serverKey->getPublicKey();
        $client = new ReadOnlyClient('http://pkd.test', $serverPk);

        foreach ([3, 5, 7, 9] as $size) {
            $leaves = [];
            for ($i = 0; $i < $size; $i++) {
                $leaves[] = "leaf-{$i}";
            }
            $tree = new Tree($leaves, 'sha256');
            $merkleRoot = $tree->getEncodedRoot();

            // Verify first, middle, and last leaf
            $positions = [0, intdiv($size, 2), $size - 1];
            foreach ($positions as $pos) {
                $leaf = "leaf-{$pos}";
                $proof = $tree->getInclusionProof($leaf);
                $result = $client->verifyInclusionProof(
                    'sha256',
                    $merkleRoot,
                    $leaf,
                    $proof,
                    $tree->getSize()
                );
                $this->assertTrue(
                    $result,
                    "Failed for leaf-{$pos} in {$size}-leaf tree"
                );
            }
        }
    }

    /**
     * @throws Throwable
     */
    public function testVerifyInclusionProofWithExtraSiblings(): void
    {
        $serverPk = $this->serverKey->getPublicKey();
        $client = new ReadOnlyClient('http://pkd.test', $serverPk);

        $leaves = ['leaf1', 'leaf2', 'leaf3', 'leaf4'];
        $tree = new Tree($leaves, 'sha256');
        $merkleRoot = $tree->getEncodedRoot();
        $proof = $tree->getInclusionProof('leaf1');

        // Add an extra bogus sibling to the proof
        $tampered = new InclusionProof(
            $proof->index,
            array_merge($proof->proof, [str_repeat("\x00", 32)])
        );

        $result = $client->verifyInclusionProof(
            'sha256',
            $merkleRoot,
            'leaf1',
            $tampered,
            $tree->getSize()
        );
        $this->assertFalse($result);
    }

    /**
     * @throws Throwable
     */
    public function testVerifyInclusionProofWithTruncatedProof(): void
    {
        $serverPk = $this->serverKey->getPublicKey();
        $client = new ReadOnlyClient('http://pkd.test', $serverPk);

        $leaves = ['leaf1', 'leaf2', 'leaf3', 'leaf4'];
        $tree = new Tree($leaves, 'sha256');
        $merkleRoot = $tree->getEncodedRoot();
        $proof = $tree->getInclusionProof('leaf1');

        // Remove the last sibling from the proof
        $truncatedNodes = array_slice($proof->proof, 0, -1);
        $truncated = new InclusionProof($proof->index, $truncatedNodes);

        $result = $client->verifyInclusionProof(
            'sha256',
            $merkleRoot,
            'leaf1',
            $truncated,
            $tree->getSize()
        );
        $this->assertFalse($result);
    }

    /**
     * @throws Throwable
     */
    public function testVerifyInclusionProofWithEmptyProofNodes(): void
    {
        $serverPk = $this->serverKey->getPublicKey();
        $client = new ReadOnlyClient('http://pkd.test', $serverPk);

        $leaves = ['leaf1', 'leaf2'];
        $tree = new Tree($leaves, 'sha256');
        $merkleRoot = $tree->getEncodedRoot();

        // Empty proof for a 2-leaf tree should fail
        $emptyProof = new InclusionProof(0, []);
        $result = $client->verifyInclusionProof(
            'sha256',
            $merkleRoot,
            'leaf1',
            $emptyProof,
            $tree->getSize()
        );
        $this->assertFalse($result);
    }

    /**
     * @throws Throwable
     */
    public function testDecodeMerkleRootThrowsOnMissingPrefix(): void
    {
        $serverPk = $this->serverKey->getPublicKey();
        $client = new ReadOnlyClient('http://pkd.test', $serverPk);

        $leaves = ['leaf1', 'leaf2'];
        $tree = new Tree($leaves, 'sha256');
        $proof = $tree->getInclusionProof('leaf1');

        // Root without proper prefix
        $invalidRoot = Base64UrlSafe::encodeUnpadded(str_repeat("\x00", 32));

        $this->expectException(ClientException::class);
        $this->expectExceptionMessage('Invalid Merkle root format');

        $client->verifyInclusionProof('sha256', $invalidRoot, 'leaf1', $proof, $tree->getSize());
    }

    /**
     * @throws Throwable
     */
    public function testDecodeMerkleRootThrowsOnInvalidLength(): void
    {
        $serverPk = $this->serverKey->getPublicKey();
        $client = new ReadOnlyClient('http://pkd.test', $serverPk);

        $leaves = ['leaf1', 'leaf2'];
        $tree = new Tree($leaves, 'sha256');
        $proof = $tree->getInclusionProof('leaf1');

        // Root with wrong length (16 bytes instead of 32)
        $invalidRoot = 'pkd-mr-v1:' . Base64UrlSafe::encodeUnpadded(str_repeat("\x00", 16));

        $this->expectException(ClientException::class);
        $this->expectExceptionMessage('Invalid Merkle root format');

        $client->verifyInclusionProof('sha256', $invalidRoot, 'leaf1', $proof, $tree->getSize());
    }

    /**
     * @throws Throwable
     */
    public function testFetchPublicKeysRejectsInvalidHashFunction(): void
    {
        $serverPk = $this->serverKey->getPublicKey();
        $client = new ReadOnlyClient('http://pkd.test', $serverPk);

        $webFingerResponse = TestHelper::createWebFingerResponse(
            'alice',
            'example.com',
            'https://example.com/users/alice'
        );

        $client->setHttpClient($this->createMockClient([$webFingerResponse]));

        $this->expectException(ClientException::class);
        $this->expectExceptionMessage('Unsupported hash function: md5');

        $client->fetchPublicKeys('alice@example.com', 'md5');
    }

    /**
     * @throws Throwable
     */
    public function testVerifyInclusionProofWithSingleLeaf(): void
    {
        $serverPk = $this->serverKey->getPublicKey();
        $client = new ReadOnlyClient('http://pkd.test', $serverPk);

        // Single leaf tree
        $leaves = ['only-leaf'];
        $tree = new Tree($leaves, 'sha256');
        $merkleRoot = $tree->getEncodedRoot();
        $proof = $tree->getInclusionProof('only-leaf');

        $result = $client->verifyInclusionProof(
            'sha256',
            $merkleRoot,
            'only-leaf',
            $proof,
            $tree->getSize()
        );

        $this->assertTrue($result);
    }

    /**
     * @throws Throwable
     */
    public function testVerifyInclusionProofWithLargeTree(): void
    {
        $serverPk = $this->serverKey->getPublicKey();
        $client = new ReadOnlyClient('http://pkd.test', $serverPk);

        // Build a larger tree
        $leaves = [];
        for ($i = 0; $i < 100; $i++) {
            $leaves[] = "leaf-{$i}";
        }
        $tree = new Tree($leaves, 'sha256');
        $merkleRoot = $tree->getEncodedRoot();

        // Verify proof for leaf in the middle
        $proof = $tree->getInclusionProof('leaf-50');

        $result = $client->verifyInclusionProof(
            'sha256',
            $merkleRoot,
            'leaf-50',
            $proof,
            $tree->getSize()
        );

        $this->assertTrue($result);

        // Verify proof for last leaf
        $proof = $tree->getInclusionProof('leaf-99');

        $result = $client->verifyInclusionProof(
            'sha256',
            $merkleRoot,
            'leaf-99',
            $proof,
            $tree->getSize()
        );

        $this->assertTrue($result);
    }

    /**
     * @throws Throwable
     */
    public function testVerifyInclusionProofWithSha384(): void
    {
        $serverPk = $this->serverKey->getPublicKey();
        $client = new ReadOnlyClient('http://pkd.test', $serverPk);

        $leaves = ['leaf1', 'leaf2', 'leaf3', 'leaf4'];
        $tree = new Tree($leaves, 'sha384');
        $merkleRoot = $tree->getEncodedRoot();

        foreach ($leaves as $leaf) {
            $proof = $tree->getInclusionProof($leaf);
            try {
                $client->verifyInclusionProof('sha384', $merkleRoot, $leaf, $proof, $tree->getSize());
                $this->fail('Accepted a non-v1 proof');
            } catch (ClientException $e) {
                $this->assertStringContainsString('Unsupported hash function', $e->getMessage());
            }
        }
    }

    /**
     * @throws Throwable
     */
    public function testVerifyInclusionProofWithSha512(): void
    {
        $serverPk = $this->serverKey->getPublicKey();
        $client = new ReadOnlyClient('http://pkd.test', $serverPk);

        $leaves = ['leaf1', 'leaf2', 'leaf3', 'leaf4'];
        $tree = new Tree($leaves, 'sha512');
        $merkleRoot = $tree->getEncodedRoot();

        foreach ($leaves as $leaf) {
            $proof = $tree->getInclusionProof($leaf);
            try {
                $client->verifyInclusionProof('sha512', $merkleRoot, $leaf, $proof, $tree->getSize());
                $this->fail('Accepted a non-v1 proof');
            } catch (ClientException $e) {
                $this->assertStringContainsString('Unsupported hash function', $e->getMessage());
            }
        }
    }

    /**
     * @throws Throwable
     */
    public function testVerifyInclusionProofWithBlake2b(): void
    {
        $serverPk = $this->serverKey->getPublicKey();
        $client = new ReadOnlyClient('http://pkd.test', $serverPk);

        $leaves = ['leaf1', 'leaf2', 'leaf3', 'leaf4'];
        $tree = new Tree($leaves, 'blake2b');
        $merkleRoot = $tree->getEncodedRoot();

        foreach ($leaves as $leaf) {
            $proof = $tree->getInclusionProof($leaf);
            try {
                $client->verifyInclusionProof('blake2b', $merkleRoot, $leaf, $proof, $tree->getSize());
                $this->fail('Accepted a non-v1 proof');
            } catch (ClientException $e) {
                $this->assertStringContainsString('Unsupported hash function', $e->getMessage());
            }
        }
    }

    /**
     * @throws Throwable
     */
    public function testVerifyInclusionProofRejectsWrongHashFunction(): void
    {
        $serverPk = $this->serverKey->getPublicKey();
        $client = new ReadOnlyClient('http://pkd.test', $serverPk);

        // Build tree with sha512
        $leaves = ['leaf1', 'leaf2', 'leaf3', 'leaf4'];
        $tree = new Tree($leaves, 'sha512');
        $merkleRoot = $tree->getEncodedRoot();
        $proof = $tree->getInclusionProof('leaf1');

        $this->expectException(ClientException::class);
        $this->expectExceptionMessage('Invalid Merkle root format');
        $client->verifyInclusionProof(
            'sha256',
            $merkleRoot,
            'leaf1',
            $proof,
            $tree->getSize()
        );
    }

    /**
     * @throws Throwable
     */
    public function testVerifyInclusionProofSha384NonPowerOfTwo(): void
    {
        $serverPk = $this->serverKey->getPublicKey();
        $client = new ReadOnlyClient('http://pkd.test', $serverPk);

        // 5 leaves = non-power-of-2, exercises edge cases
        $leaves = ['a', 'b', 'c', 'd', 'e'];
        $tree = new Tree($leaves, 'sha384');
        $merkleRoot = $tree->getEncodedRoot();

        foreach ($leaves as $leaf) {
            $proof = $tree->getInclusionProof($leaf);
            try {
                $client->verifyInclusionProof('sha384', $merkleRoot, $leaf, $proof, $tree->getSize());
                $this->fail('Accepted a non-v1 proof');
            } catch (ClientException $e) {
                $this->assertStringContainsString('Unsupported hash function', $e->getMessage());
            }
        }
    }

    /**
     * @throws Throwable
     */
    public function testFetchAndVerifyPublicKeysThrowsOnMissingProofFields(): void
    {
        $directory = new Directory();
        $serverPk = $directory->http->getPublicKey();
        $client = new ReadOnlyClient($directory->url, $serverPk);
        $client->withVerification($directory->policy());

        $actorUrl = 'https://example.com/users/alice';

        $directory->add(actor: $actorUrl);
        $tree = $directory->tree;
        $merkleRoot = $tree->getEncodedRoot();

        $webFingerResponse = TestHelper::createWebFingerResponse(
            'alice',
            'example.com',
            $actorUrl
        );

        $row = $directory->key(0);
        unset($row['inclusion-proof']);

        $keysResponse = TestHelper::createSignedJsonResponse(
            $directory->http,
            [
                'actor-id' => $actorUrl,
                'public-keys' => [$row],
                'merkle-root' => $merkleRoot,
                'tree-size' => (string) $tree->getSize(),
            ],
            'fedi-e2ee:v1/api/actor/get-keys'
        );

        $client->setHttpClient($this->createMockClient([
            $webFingerResponse,
            $keysResponse,
            $directory->witnesses(),
            $directory->page(),
        ]));

        $this->expectException(ClientException::class);
        $this->expectExceptionMessage('Expected an inclusion proof array');

        $client->fetchPublicKeys('alice@example.com');
    }

    /**
     * @throws Throwable
     */
    public function testFetchAndVerifyAuxDataWithValidProof(): void
    {
        $directory = new Directory();
        $serverPk = $directory->http->getPublicKey();

        // Register test extension
        $testExtension = new class() implements ExtensionInterface {
            public function getAuxDataType(): string
            {
                return 'test-type';
            }

            public function getRejectionReason(): string
            {
                return 'Invalid';
            }

            public function isValid(string $auxData): bool
            {
                return true;
            }
        };
        $registry = new Registry();
        $registry->addAuxDataType($testExtension);
        $client = new ReadOnlyClient($directory->url, $serverPk, $registry);
        $client->withVerification($directory->policy());

        $actorUrl = 'https://example.com/users/alice';

        $directory->add(actor: $actorUrl);
        $directory->append('AddAuxData', [
            'actor' => $actorUrl,
            'aux-type' => 'test-type',
            'aux-data' => 'test-payload',
        ]);
        $tree = $directory->tree;
        $merkleRoot = $tree->getEncodedRoot();

        $webFingerResponse = TestHelper::createWebFingerResponse(
            'alice',
            'example.com',
            $actorUrl
        );

        $row = $directory->aux(1) + [
            'aux-data' => 'test-payload',
            'actor-id' => $actorUrl,
        ];

        $auxInfoResponse = TestHelper::createAuxInfoWithProofsResponse(
            $directory->http,
            $actorUrl,
            [$row],
            $merkleRoot,
            $tree->getSize()
        );

        $client->setHttpClient($this->createMockClient([
            $webFingerResponse,
            $auxInfoResponse,
            $directory->witnesses(),
            $directory->page(),
        ]));

        $result = $client->fetchAuxData('alice@example.com', 'test-type');

        $this->assertCount(1, $result);
        $this->assertInstanceOf(VerifiedAuxData::class, $result[0]);
        $this->assertSame('test-payload', $result[0]->auxData->data);
        $this->assertSame('test-type', $result[0]->auxData->type);
        $this->assertSame($merkleRoot, $result[0]->merkleRoot);
        $this->assertSame($result[0]->recordRoot, $result[0]->merkleRoot);
    }

    /**
     * @throws Throwable
     */
    public function testFetchAndVerifyAuxDataThrowsOnMissingProofFields(): void
    {
        $directory = new Directory();
        $serverPk = $directory->http->getPublicKey();

        $testExtension = new class() implements ExtensionInterface {
            public function getAuxDataType(): string
            {
                return 'test-type';
            }

            public function getRejectionReason(): string
            {
                return 'Invalid';
            }

            public function isValid(string $auxData): bool
            {
                return true;
            }
        };
        $registry = new Registry();
        $registry->addAuxDataType($testExtension);
        $client = new ReadOnlyClient($directory->url, $serverPk, $registry);
        $client->withVerification($directory->policy());

        $actorUrl = 'https://example.com/users/alice';

        $directory->add(actor: $actorUrl);
        $directory->append('AddAuxData', [
            'actor' => $actorUrl,
            'aux-type' => 'test-type',
            'aux-data' => 'test-payload',
        ]);
        $tree = $directory->tree;
        $merkleRoot = $tree->getEncodedRoot();

        $webFingerResponse = TestHelper::createWebFingerResponse(
            'alice',
            'example.com',
            $actorUrl
        );

        $row = $directory->aux(1) + [
            'aux-data' => 'test-payload',
            'actor-id' => $actorUrl,
        ];
        unset($row['inclusion-proof']);

        $auxInfoResponse = TestHelper::createAuxInfoWithProofsResponse(
            $directory->http,
            $actorUrl,
            [$row],
            $merkleRoot,
            $tree->getSize()
        );

        $client->setHttpClient($this->createMockClient([
            $webFingerResponse,
            $auxInfoResponse,
            $directory->witnesses(),
            $directory->page(),
        ]));

        $this->expectException(ClientException::class);
        $this->expectExceptionMessage('Expected an inclusion proof array');

        $client->fetchAuxData('alice@example.com', 'test-type');
    }

    /**
     * @throws Throwable
     */
    public function testFetchAndVerifyAuxDataThrowsOnInvalidProof(): void
    {
        $directory = new Directory();
        $serverPk = $directory->http->getPublicKey();

        $testExtension = new class() implements ExtensionInterface {
            public function getAuxDataType(): string
            {
                return 'test-type';
            }

            public function getRejectionReason(): string
            {
                return 'Invalid';
            }

            public function isValid(string $auxData): bool
            {
                return true;
            }
        };
        $registry = new Registry();
        $registry->addAuxDataType($testExtension);
        $client = new ReadOnlyClient($directory->url, $serverPk, $registry);
        $client->withVerification($directory->policy());

        $actorUrl = 'https://example.com/users/alice';

        $directory->add(actor: $actorUrl);
        $directory->append('AddAuxData', [
            'actor' => $actorUrl,
            'aux-type' => 'test-type',
            'aux-data' => 'test-payload',
        ]);
        $tree = $directory->tree;
        $merkleRoot = $tree->getEncodedRoot();

        $webFingerResponse = TestHelper::createWebFingerResponse(
            'alice',
            'example.com',
            $actorUrl
        );

        $row = $directory->aux(1) + [
            'aux-data' => 'test-payload',
            'actor-id' => $actorUrl,
        ];
        $row['inclusion-proof'] = [Base64UrlSafe::encodeUnpadded(random_bytes(32))];

        $auxInfoResponse = TestHelper::createAuxInfoWithProofsResponse(
            $directory->http,
            $actorUrl,
            [$row],
            $merkleRoot,
            $tree->getSize()
        );

        $client->setHttpClient($this->createMockClient([
            $webFingerResponse,
            $auxInfoResponse,
            $directory->witnesses(),
            $directory->page(),
        ]));

        $this->expectException(ClientException::class);
        $this->expectExceptionMessage('Inclusion proof verification failed');

        $client->fetchAuxData('alice@example.com', 'test-type');
    }

    /**
     * @throws Throwable
     */
    public function testFetchAndVerifyAuxDataFiltersOnType(): void
    {
        $directory = new Directory();
        $serverPk = $directory->http->getPublicKey();

        $testExtension = new class() implements ExtensionInterface {
            public function getAuxDataType(): string
            {
                return 'wanted-type';
            }

            public function getRejectionReason(): string
            {
                return 'Invalid';
            }

            public function isValid(string $auxData): bool
            {
                return true;
            }
        };
        $registry = new Registry();
        $registry->addAuxDataType($testExtension);
        $client = new ReadOnlyClient($directory->url, $serverPk, $registry);
        $client->withVerification($directory->policy());

        $actorUrl = 'https://example.com/users/alice';

        $directory->add(actor: $actorUrl);
        $directory->append('AddAuxData', [
            'actor' => $actorUrl,
            'aux-type' => 'wanted-type',
            'aux-data' => 'wanted-payload',
        ]);
        $directory->append('AddAuxData', [
            'actor' => $actorUrl,
            'aux-type' => 'age-v1',
            'aux-data' => Directory::AGE,
        ]);
        $tree = $directory->tree;
        $merkleRoot = $tree->getEncodedRoot();

        $webFingerResponse = TestHelper::createWebFingerResponse(
            'alice',
            'example.com',
            $actorUrl
        );

        $row = $directory->aux(1) + [
            'aux-data' => 'wanted-payload',
            'actor-id' => $actorUrl,
        ];

        $auxInfoResponse = TestHelper::createAuxInfoWithProofsResponse(
            $directory->http,
            $actorUrl,
            [$directory->aux(2), $row],
            $merkleRoot,
            $tree->getSize()
        );

        $client->setHttpClient($this->createMockClient([
            $webFingerResponse,
            $auxInfoResponse,
            $directory->witnesses(),
            $directory->page(),
        ]));

        $result = $client->fetchAuxData('alice@example.com', 'wanted-type');

        // Only the wanted-type entry should be returned
        $this->assertCount(1, $result);
        $this->assertSame('wanted-payload', $result[0]->auxData->data);
        $this->assertSame('wanted-type', $result[0]->auxData->type);
    }

    /**
     * @throws Throwable
     */
    public function testFetchAndVerifyAuxDataWithMultipleValidEntries(): void
    {
        $directory = new Directory();
        $serverPk = $directory->http->getPublicKey();

        $testExtension = new class() implements ExtensionInterface {
            public function getAuxDataType(): string
            {
                return 'test-type';
            }

            public function getRejectionReason(): string
            {
                return 'Invalid';
            }

            public function isValid(string $auxData): bool
            {
                return true;
            }
        };
        $registry = new Registry();
        $registry->addAuxDataType($testExtension);
        $client = new ReadOnlyClient($directory->url, $serverPk, $registry);
        $client->withVerification($directory->policy());

        $actorUrl = 'https://example.com/users/alice';

        $directory->add(actor: $actorUrl);
        $payloads = ['payload-1', 'payload-2', 'payload-3'];
        foreach ($payloads as $payload) {
            $directory->append('AddAuxData', [
                'actor' => $actorUrl,
                'aux-type' => 'test-type',
                'aux-data' => $payload,
            ]);
        }
        $tree = $directory->tree;
        $merkleRoot = $tree->getEncodedRoot();

        $webFingerResponse = TestHelper::createWebFingerResponse(
            'alice',
            'example.com',
            $actorUrl
        );

        $auxiliary = [];
        foreach ($payloads as $i => $payload) {
            $auxiliary[] = $directory->aux($i + 1) + [
                'aux-data' => $payload,
                'actor-id' => $actorUrl,
            ];
        }

        $auxInfoResponse = TestHelper::createAuxInfoWithProofsResponse(
            $directory->http,
            $actorUrl,
            $auxiliary,
            $merkleRoot,
            $tree->getSize()
        );

        $client->setHttpClient($this->createMockClient([
            $webFingerResponse,
            $auxInfoResponse,
            $directory->witnesses(),
            $directory->page(),
        ]));

        $result = $client->fetchAuxData('alice@example.com', 'test-type');

        $this->assertCount(3, $result);
        $this->assertSame('payload-1', $result[0]->auxData->data);
        $this->assertSame('payload-2', $result[1]->auxData->data);
        $this->assertSame('payload-3', $result[2]->auxData->data);
    }

    /**
     * @throws Throwable
     */
    public function testFetchPublicKeysHappyPath(): void
    {
        $directory = new Directory();
        $serverPk = $directory->http->getPublicKey();
        $client = new ReadOnlyClient($directory->url, $serverPk);
        $client->withVerification($directory->policy());

        $actorUrl = 'https://example.com/users/alice';

        $directory->add(actor: $actorUrl);
        $directory->add($this->serverKey, $actorUrl, $directory->alice);
        $key1 = $directory->alice->getPublicKey();
        $key2 = $this->serverKey->getPublicKey();
        $tree = $directory->tree;
        $merkleRoot = $tree->getEncodedRoot();

        $webFingerResponse = TestHelper::createWebFingerResponse(
            'alice',
            'example.com',
            $actorUrl
        );

        $first = $directory->key(0) + ['trusted' => true];
        $second = $directory->key(1) + ['trusted' => false];

        $keysResponse = TestHelper::createSignedJsonResponse(
            $directory->http,
            [
                'actor-id' => $actorUrl,
                'public-keys' => [$first, $second],
                'merkle-root' => $merkleRoot,
                'tree-size' => (string) $tree->getSize(),
            ],
            'fedi-e2ee:v1/api/actor/get-keys'
        );

        $client->setHttpClient($this->createMockClient([
            $webFingerResponse,
            $keysResponse,
            $directory->witnesses(),
            $directory->page(),
        ]));

        $result = $client->fetchPublicKeys('alice@example.com');

        // Verify returned array
        $this->assertCount(2, $result);

        // First key
        $this->assertInstanceOf(VerifiedPublicKey::class, $result[0]);
        $this->assertSame($merkleRoot, $result[0]->merkleRoot);
        $this->assertSame(0, $result[0]->leafIndex);
        $this->assertSame(
            $key1->toString(),
            $result[0]->publicKey->toString()
        );

        // Do not propagate arbitrary trust flags or proof fields.
        $meta1 = $result[0]->publicKey->getMetadata();
        $this->assertSame($first['key-id'], $meta1['key-id']);
        $this->assertSame($first['created'], $meta1['created']);
        $this->assertArrayNotHasKey('trusted', $meta1);
        $this->assertArrayNotHasKey('entry', $meta1);
        $this->assertArrayNotHasKey('public-key', $meta1);
        $this->assertArrayNotHasKey('inclusion-proof', $meta1);
        $this->assertArrayNotHasKey('merkle-leaf', $meta1);
        $this->assertArrayNotHasKey('leaf-index', $meta1);

        // Second key
        $this->assertInstanceOf(VerifiedPublicKey::class, $result[1]);
        $this->assertSame($merkleRoot, $result[1]->merkleRoot);
        $this->assertSame(1, $result[1]->leafIndex);
        $this->assertSame(
            $key2->toString(),
            $result[1]->publicKey->toString()
        );
        $meta2 = $result[1]->publicKey->getMetadata();
        $this->assertSame($second['key-id'], $meta2['key-id']);
        $this->assertSame($second['created'], $meta2['created']);
        $this->assertArrayNotHasKey('trusted', $meta2);
        $this->assertArrayNotHasKey('entry', $meta2);
        $this->assertArrayNotHasKey('public-key', $meta2);
        $this->assertArrayNotHasKey('inclusion-proof', $meta2);
        $this->assertArrayNotHasKey('merkle-leaf', $meta2);
        $this->assertArrayNotHasKey('leaf-index', $meta2);
    }

    /**
     * @throws Throwable
     */
    public function testFetchPublicKeysTreeSizeCoercion(): void
    {
        $directory = new Directory();
        $serverPk = $directory->http->getPublicKey();
        $client = new ReadOnlyClient($directory->url, $serverPk);
        $client->withVerification($directory->policy());

        $actorUrl = 'https://example.com/users/bob';

        $directory->add(actor: $actorUrl);
        $directory->add($this->serverKey, 'https://example.com/users/alice');
        $tree = $directory->tree;
        $merkleRoot = $tree->getEncodedRoot();

        $webFingerResponse = TestHelper::createWebFingerResponse(
            'bob',
            'example.com',
            $actorUrl
        );

        $row = $directory->key(0);

        // tree-size as string "2" instead of int 2
        $keysResponse = TestHelper::createSignedJsonResponse(
            $directory->http,
            [
                'actor-id' => $actorUrl,
                'public-keys' => [$row],
                'merkle-root' => $merkleRoot,
                'tree-size' => (string) $tree->getSize(),
            ],
            'fedi-e2ee:v1/api/actor/get-keys'
        );

        $client->setHttpClient($this->createMockClient([
            $webFingerResponse,
            $keysResponse,
            $directory->witnesses(),
            $directory->page(),
        ]));

        $result = $client->fetchPublicKeys('bob@example.com');

        $this->assertCount(1, $result);
        $this->assertSame(2, $result[0]->treeSize);
    }

    /**
     * @throws Throwable
     */
    public function testFetchPublicKeysThrowsOnNonStringMerkleRoot(): void
    {
        $directory = new Directory();
        $serverPk = $directory->http->getPublicKey();
        $client = new ReadOnlyClient($directory->url, $serverPk);
        $client->withVerification($directory->policy());

        $actorUrl = 'https://example.com/users/alice';

        $webFingerResponse = TestHelper::createWebFingerResponse(
            'alice',
            'example.com',
            $actorUrl
        );

        $keysResponse = TestHelper::createSignedJsonResponse(
            $directory->http,
            [
                'actor-id' => $actorUrl,
                'public-keys' => [],
                'merkle-root' => 12345,
                'tree-size' => '0'
            ],
            'fedi-e2ee:v1/api/actor/get-keys'
        );

        $client->setHttpClient($this->createMockClient([$webFingerResponse, $keysResponse]));

        $this->expectException(ClientException::class);
        $this->expectExceptionMessage('Missing or invalid merkle-root');

        $client->fetchPublicKeys('alice@example.com');
    }

    /**
     * @throws Throwable
     */
    public function testFetchPublicKeysThrowsOnNonArrayPublicKeys(): void
    {
        $directory = new Directory();
        $serverPk = $directory->http->getPublicKey();
        $client = new ReadOnlyClient($directory->url, $serverPk);
        $client->withVerification($directory->policy());

        $actorUrl = 'https://example.com/users/alice';

        $webFingerResponse = TestHelper::createWebFingerResponse(
            'alice',
            'example.com',
            $actorUrl
        );

        $keysResponse = TestHelper::createSignedJsonResponse(
            $directory->http,
            [
                'actor-id' => $actorUrl,
                'public-keys' => 'not-an-array',
                'merkle-root' => Wire::EMPTY,
                'tree-size' => '0'
            ],
            'fedi-e2ee:v1/api/actor/get-keys'
        );

        $client->setHttpClient($this->createMockClient([$webFingerResponse, $keysResponse]));

        $this->expectException(ClientException::class);
        $this->expectExceptionMessage('Expected a list in public-keys');

        $client->fetchPublicKeys('alice@example.com');
    }

    /**
     * @throws Throwable
     */
    public function testFetchPublicKeysThrowsOnFailedInclusionProof(): void
    {
        $directory = new Directory();
        $serverPk = $directory->http->getPublicKey();
        $client = new ReadOnlyClient($directory->url, $serverPk);
        $client->withVerification($directory->policy());

        $actorUrl = 'https://example.com/users/alice';

        $directory->add(actor: $actorUrl);
        $directory->add($this->serverKey, $actorUrl, $directory->alice);
        $tree = $directory->tree;
        $merkleRoot = $tree->getEncodedRoot();

        $webFingerResponse = TestHelper::createWebFingerResponse(
            'alice',
            'example.com',
            $actorUrl
        );

        $row = $directory->key(0);
        $row['inclusion-proof'] = [Base64UrlSafe::encodeUnpadded(random_bytes(32))];

        $keysResponse = TestHelper::createSignedJsonResponse(
            $directory->http,
            [
                'actor-id' => $actorUrl,
                'public-keys' => [$row, $directory->key(1)],
                'merkle-root' => $merkleRoot,
                'tree-size' => (string) $tree->getSize(),
            ],
            'fedi-e2ee:v1/api/actor/get-keys'
        );

        $client->setHttpClient($this->createMockClient([
            $webFingerResponse,
            $keysResponse,
            $directory->witnesses(),
            $directory->page(),
        ]));

        $this->expectException(ClientException::class);
        $this->expectExceptionMessage('Inclusion proof verification failed');

        $client->fetchPublicKeys('alice@example.com');
    }

    /**
     * @throws Throwable
     */
    public function testFetchAuxDataThrowsOnNonStringMerkleRoot(): void
    {
        $directory = new Directory();
        $serverPk = $directory->http->getPublicKey();

        $testExtension = new class() implements ExtensionInterface {
            public function getAuxDataType(): string
            {
                return 'test-type';
            }

            public function getRejectionReason(): string
            {
                return 'Invalid';
            }

            public function isValid(string $auxData): bool
            {
                return true;
            }
        };
        $registry = new Registry();
        $registry->addAuxDataType($testExtension);
        $client = new ReadOnlyClient($directory->url, $serverPk, $registry);
        $client->withVerification($directory->policy());

        $actorUrl = 'https://example.com/users/alice';

        $webFingerResponse = TestHelper::createWebFingerResponse(
            'alice',
            'example.com',
            $actorUrl
        );

        $auxInfoResponse = TestHelper::createSignedJsonResponse(
            $directory->http,
            [
                'actor-id' => $actorUrl,
                'auxiliary' => [],
                'merkle-root' => 12345,
                'tree-size' => '0'
            ],
            'fedi-e2ee:v1/api/actor/aux-info'
        );

        $client->setHttpClient($this->createMockClient([$webFingerResponse, $auxInfoResponse]));

        $this->expectException(ClientException::class);
        $this->expectExceptionMessage('Missing or invalid merkle-root');

        $client->fetchAuxData('alice@example.com', 'test-type');
    }

    /**
     * @throws Throwable
     */
    public function testFetchAuxDataThrowsOnNonArrayAuxiliary(): void
    {
        $directory = new Directory();
        $serverPk = $directory->http->getPublicKey();

        $testExtension = new class() implements ExtensionInterface {
            public function getAuxDataType(): string
            {
                return 'test-type';
            }

            public function getRejectionReason(): string
            {
                return 'Invalid';
            }

            public function isValid(string $auxData): bool
            {
                return true;
            }
        };
        $registry = new Registry();
        $registry->addAuxDataType($testExtension);
        $client = new ReadOnlyClient($directory->url, $serverPk, $registry);
        $client->withVerification($directory->policy());

        $actorUrl = 'https://example.com/users/alice';

        $webFingerResponse = TestHelper::createWebFingerResponse(
            'alice',
            'example.com',
            $actorUrl
        );

        $auxInfoResponse = TestHelper::createSignedJsonResponse(
            $directory->http,
            [
                'actor-id' => $actorUrl,
                'auxiliary' => 'not-an-array',
                'merkle-root' => Wire::EMPTY,
                'tree-size' => '0'
            ],
            'fedi-e2ee:v1/api/actor/aux-info'
        );

        $client->setHttpClient($this->createMockClient([$webFingerResponse, $auxInfoResponse]));

        $this->expectException(ClientException::class);
        $this->expectExceptionMessage('Expected a list in auxiliary');

        $client->fetchAuxData('alice@example.com', 'test-type');
    }

    /**
     * @throws Throwable
     */
    public function testFetchAuxDataTreeSizeCoercion(): void
    {
        $directory = new Directory();
        $serverPk = $directory->http->getPublicKey();

        $testExtension = new class() implements ExtensionInterface {
            public function getAuxDataType(): string
            {
                return 'test-type';
            }

            public function getRejectionReason(): string
            {
                return 'Invalid';
            }

            public function isValid(string $auxData): bool
            {
                return true;
            }
        };
        $registry = new Registry();
        $registry->addAuxDataType($testExtension);
        $client = new ReadOnlyClient($directory->url, $serverPk, $registry);
        $client->withVerification($directory->policy());

        $actorUrl = 'https://example.com/users/alice';

        $directory->add(actor: $actorUrl);
        $directory->append('AddAuxData', [
            'actor' => $actorUrl,
            'aux-type' => 'test-type',
            'aux-data' => 'test-payload',
        ]);
        $tree = $directory->tree;
        $merkleRoot = $tree->getEncodedRoot();

        $webFingerResponse = TestHelper::createWebFingerResponse(
            'alice',
            'example.com',
            $actorUrl
        );

        $row = $directory->aux(1) + [
            'aux-data' => 'test-payload',
            'actor-id' => $actorUrl,
        ];

        // tree-size as string instead of int
        $auxInfoResponse = TestHelper::createSignedJsonResponse(
            $directory->http,
            [
                'actor-id' => $actorUrl,
                'auxiliary' => [$row],
                'merkle-root' => $merkleRoot,
                'tree-size' => (string) $tree->getSize()
            ],
            'fedi-e2ee:v1/api/actor/aux-info'
        );

        $client->setHttpClient($this->createMockClient([
            $webFingerResponse,
            $auxInfoResponse,
            $directory->witnesses(),
            $directory->page(),
        ]));

        $result = $client->fetchAuxData('alice@example.com', 'test-type');

        $this->assertCount(1, $result);
        $this->assertSame(2, $result[0]->treeSize);
    }

    /**
     * @throws Throwable
     */
    public function testFetchPublicKeysThrowsOnNonNumericTreeSize(): void
    {
        $directory = new Directory();
        $serverPk = $directory->http->getPublicKey();
        $client = new ReadOnlyClient($directory->url, $serverPk);
        $client->withVerification($directory->policy());

        $actorUrl = 'https://example.com/users/alice';

        $webFingerResponse = TestHelper::createWebFingerResponse(
            'alice',
            'example.com',
            $actorUrl
        );

        $keysResponse = TestHelper::createSignedJsonResponse(
            $directory->http,
            [
                'actor-id' => $actorUrl,
                'public-keys' => [],
                'merkle-root' => Wire::EMPTY,
                'tree-size' => 'not-a-number'
            ],
            'fedi-e2ee:v1/api/actor/get-keys'
        );

        $client->setHttpClient($this->createMockClient([$webFingerResponse, $keysResponse]));

        $this->expectException(ClientException::class);
        $this->expectExceptionMessage('Invalid tree-size');

        $client->fetchPublicKeys('alice@example.com');
    }

    /**
     * @throws Throwable
     */
    public function testFetchAuxDataThrowsOnNonNumericTreeSize(): void
    {
        $directory = new Directory();
        $serverPk = $directory->http->getPublicKey();

        $testExtension = new class() implements ExtensionInterface {
            public function getAuxDataType(): string
            {
                return 'test-type';
            }

            public function getRejectionReason(): string
            {
                return 'Invalid';
            }

            public function isValid(string $auxData): bool
            {
                return true;
            }
        };
        $registry = new Registry();
        $registry->addAuxDataType($testExtension);
        $client = new ReadOnlyClient($directory->url, $serverPk, $registry);
        $client->withVerification($directory->policy());

        $actorUrl = 'https://example.com/users/alice';

        $webFingerResponse = TestHelper::createWebFingerResponse(
            'alice',
            'example.com',
            $actorUrl
        );

        $auxInfoResponse = TestHelper::createSignedJsonResponse(
            $directory->http,
            [
                'actor-id' => $actorUrl,
                'auxiliary' => [],
                'merkle-root' => Wire::EMPTY,
                'tree-size' => 'not-a-number'
            ],
            'fedi-e2ee:v1/api/actor/aux-info'
        );

        $client->setHttpClient($this->createMockClient([$webFingerResponse, $auxInfoResponse]));

        $this->expectException(ClientException::class);
        $this->expectExceptionMessage('Invalid tree-size');

        $client->fetchAuxData('alice@example.com', 'test-type');
    }

    public static function hashFunctionProvider(): array
    {
        return [
            ['blake2b'],
            ['sha256'],
            ['sha384'],
            ['sha512'],
        ];
    }

    /**
     * @throws Throwable
     */
    #[DataProvider("hashFunctionProvider")]
    public function testHardCodedHashLengths(string $hashFunc): void
    {
        if ($hashFunc === 'blake2b') {
            $expectedHashLength = 32;
        } else {
            $expectedHashLength = strlen(hash($hashFunc, '', true));
        }
        // strlen("pkd-mr-v1:") == 10
        $expectedEncodedLength = 10 + (int) ceil($expectedHashLength * 4 / 3);
        $serverPk = $this->serverKey->getPublicKey();
        $client = new ReadOnlyClient('http://pkd.test', $serverPk);

        // Build a simple tree with known leaves
        $leaves = ['leaf1', 'leaf2', 'leaf3', 'leaf4'];
        $tree = new Tree($leaves, $hashFunc);
        $rawRoot = $tree->getRoot();
        $this->assertNotNull($rawRoot);
        $this->assertSame($expectedHashLength, strlen($rawRoot));
        $merkleRoot = $tree->getEncodedRoot();
        $this->assertSame($expectedEncodedLength, strlen($merkleRoot));

        // We need to actually fail if the code is mutated:
        $proof = $tree->getInclusionProof('leaf1');
        if ($hashFunc !== 'sha256') {
            $this->expectException(ClientException::class);
            $this->expectExceptionMessage('Unsupported hash function');
        }
        $result = $client->verifyInclusionProof(
            $hashFunc,
            $merkleRoot,
            'leaf1',
            $proof,
            $tree->getSize()
        );
        $this->assertTrue($result, 'Inclusion proof verification failed');
    }

    public static function merkleRootProvider(): array
    {
        return [
            ['blake2b', 32],
            ['sha256', 32],
            ['sha384', 48],
            ['sha512', 64],
        ];
    }

    #[DataProvider("merkleRootProvider")]
    public function testDecodeMerkleRoot(string $hashFunc, int $zeroes): void
    {
        $serverPk = $this->serverKey->getPublicKey();
        $client = new ReadOnlyClient('http://pkd.test', $serverPk);
        $encoded = (new Tree([], $hashFunc))->getEncodedRoot();
        if ($hashFunc !== 'sha256') {
            $this->expectException(ClientException::class);
            $this->expectExceptionMessage('Unsupported hash function');
        }
        $out = $client->decodeMerkleRoot($encoded, $hashFunc);
        $this->assertSame($zeroes, strlen($out));
    }

    /**
     * @throws Throwable
     */
    public function testV1RejectsOtherHashesAndLongRoots(): void
    {
        $client = new ReadOnlyClient(Directory::LOG, $this->serverKey->getPublicKey());
        foreach (['sha384', 'sha512', 'blake2b'] as $hash) {
            try {
                $client->fetchPublicKeys(Directory::ALICE, $hash);
                $this->fail('Non-v1 hash accepted');
            } catch (ClientException $e) {
                $this->assertStringContainsString('Unsupported hash', $e->getMessage());
            }
        }
        $this->expectException(ClientException::class);
        $client->decodeMerkleRoot('pkd-mr-v1:' . Base64UrlSafe::encodeUnpadded(random_bytes(33)), 'sha256');
    }

    /**
     * @throws Throwable
     */
    public function testInsertionRootsAtEveryPositionThroughNineLeaves(): void
    {
        $entries = [];
        $prefixes = [];
        for ($size = 1; $size <= 9; ++$size) {
            $entries[] = random_bytes(2484);
            $tree = new Tree($entries);
            $prefixes[] = $tree->getEncodedRoot();
            $head = new Head($size, $tree->getEncodedRoot());
            foreach ($entries as $index => $entry) {
                $proof = $tree->getInclusionProof($entry);
                $row = (object) [
                    'leaf-index' => (string) $index,
                    'tree-size' => (string) $size,
                    'merkle-root' => $head->root,
                    'entry' => Base64UrlSafe::encodeUnpadded($entry),
                    'inclusion-proof' => $proof->jsonSerialize()['proof'],
                ];
                $this->assertSame($index, $head->inclusion($row, $prefixes[$index]));
            }
        }
    }

    /**
     * @throws Throwable
     */
    public function testStrictTreeCoordinates(): void
    {
        foreach ([0, 1, false, null, '-1', '01', '+1', ' 1', "1\n", '1e1', '9223372036854775808'] as $bad) {
            foreach (['tree-size', 'leaf-index'] as $field) {
                try {
                    Wire::coordinate((object) [$field => $bad], $field);
                    $this->fail('Invalid coordinate accepted');
                } catch (ClientException $e) {
                    $this->assertStringContainsString($field, $e->getMessage());
                }
            }
        }
        $this->assertSame(PHP_INT_MAX, Wire::coordinate((object) ['n' => '9223372036854775807'], 'n'));
        $this->expectException(ClientException::class);
        new Head(0, Wire::FIRST);
    }

    /**
     * @throws Throwable
     */
    public function testAuthenticatedEmptyAndSignedNotFoundAreDifferent(): void
    {
        $directory = new Directory();
        $client = $directory->client([$directory->keys([]), $directory->witnesses()]);
        $result = $client->lookupPublicKeys(Directory::ALICE);

        $this->assertSame([], $result->items);
        $this->assertSame(Wire::EMPTY, $result->head->root);

        $missing = TestHelper::createSignedResponse(
            $directory->http,
            404,
            ['Content-Type' => 'application/json'],
            json_encode([
                '!pkd-context' => 'fedi-e2ee:v1/api/error',
                'error' => 'not_found',
                'message' => 'No data',
            ])
        );

        $this->expectException(UnknownState::class);
        $this->expectExceptionCode(404);
        $directory->client([$missing])->fetchPublicKeys(Directory::ALICE);
    }

    /**
     * @throws Throwable
     */
    public function testChangedBodyStatusMissingCoverageAndDuplicateNames(): void
    {
        $directory = new Directory();
        $valid = $directory->keys([]);
        $body = (string) $valid->getBody();
        $headers = ['Content-Type' => 'application/json'];
        $httpKey = $directory->http;
        $bad = [
            $valid->withBody(Utils::streamFor($body . ' ')),
            $valid->withStatus(404),
            TestHelper::createSignedResponse($httpKey, 200, $headers, $body, ['@status', 'content-type']),
            TestHelper::createSignedResponse($httpKey, 200, $headers, $body, ['content-digest', 'content-type']),
            TestHelper::createSignedResponse($httpKey, 200, $headers, '{"actor-\u0069d":"x",' . substr($body, 1)),
        ];
        foreach ($bad as $response) {
            try {
                $directory->client([$response])->fetchPublicKeys(Directory::ALICE);
                $this->fail('Invalid response authenticated');
            } catch (ClientException $e) {
                $this->assertMatchesRegularExpression('/HTTP Signature|Invalid JSON/', $e->getMessage());
            }
        }
    }

    /**
     * @throws Throwable
     */
    public function testTwoRequiredHttpLabelsUseIndependentBases(): void
    {
        $directory = new Directory();
        $response = $directory->keys([]);
        $dual = (new HttpSignature('pq'))->sign(
            $this->serverKey,
            $response,
            ['content-digest', 'content-type', '@status']
        );
        $client = $directory->client([])->withHttpSignatures([
            'sig1' => $directory->http->getPublicKey(),
            'pq' => $this->serverKey->getPublicKey(),
        ]);
        $client->verifyHttpSignature($dual);
        $this->expectException(ClientException::class);
        $client->verifyHttpSignature($response);
    }

    /**
     * @throws Throwable
     */
    public function testWrongActorContextAndListShape(): void
    {
        $directory = new Directory();
        $fields = $directory->head() + ['actor-id' => Directory::ALICE, 'public-keys' => []];
        foreach ([
            $directory->keys([], strtolower(Directory::ALICE)),
            $directory->keys([], rtrim(Directory::ALICE, '/')),
            $directory->signed('actor/aux-info', $fields),
            $directory->signed('actor/get-keys', ['public-keys' => (object) []] + $fields),
            $directory->signed('actor/get-keys', ['tree-size' => 0] + $fields),
            $directory->signed('actor/get-keys', ['merkle-root' => Wire::FIRST] + $fields),
        ] as $response) {
            try {
                $directory->client([$response, $directory->witnesses()])->fetchPublicKeys(Directory::ALICE);
                $this->fail('Accepted incorrect lookup');
            } catch (ClientException $e) {
                $this->assertNotInstanceOf(UnknownState::class, $e);
            }
        }
    }

    /**
     * @throws Throwable
     */
    public function testWitnessThresholdIdentityAndFreshness(): void
    {
        $directory = new Directory();
        $quorum = new Policy(
            Directory::LOG,
            [$directory->log->getPublicKey()],
            [
                'W' => $directory->witness->getPublicKey(),
                'other' => $this->serverKey->getPublicKey(),
            ],
            2,
            $directory->store
        );
        $token = $directory->observation();
        $cases = [
            [[$token, $token], $quorum],
            [[$directory->observation(400)], $directory->policy()],
            [[$directory->observation(-100)], $directory->policy()],
        ];

        foreach ($cases as [$tokens, $policy]) {
            $client = $directory->client([$directory->keys([]), $directory->witnesses($tokens)], policy: $policy);
            try {
                $client->fetchPublicKeys(Directory::ALICE);
                $this->fail('Expected witness failure');
            } catch (UnknownState $e) {
                $this->assertStringContainsString('distinct, fresh', $e->getMessage());
            }
        }
        $this->assertNull($directory->store->load(Directory::LOG));
    }

    /**
     * @throws Throwable
     */
    public function testAlteredRowOrProofCannotReuseGenuineEnrollment(): void
    {
        $directory = new Directory();
        $directory->add();
        $row = $directory->key(0);
        $client = $directory->client([$directory->keys([$row]), $directory->witnesses(), $directory->page()]);
        $result = $client->fetchPublicKeys(Directory::ALICE);
        $this->assertSame($directory->alice->getPublicKey()->toString(), $result[0]->publicKey->toString());
        $before = $directory->store->load(Directory::LOG);
        foreach ([
            ['public-key' => $this->serverKey->getPublicKey()->toString()],
            ['tree-size' => '2'],
            ['merkle-root' => Wire::EMPTY],
            ['leaf-index' => 0],
            ['leaf-index' => '1'],
            ['entry' => substr($row['entry'], 0, -4)],
            ['inclusion-proof' => ['bad']],
            ['record-root' => Wire::EMPTY],
            ['actor-id' => Directory::BOB],
            ['key-id' => 'bad'],
        ] as $change) {
            try {
                $client = $directory->client([$directory->keys([$change + $row]), $directory->witnesses()]);
                $client->fetchPublicKeys(Directory::ALICE);
                $this->fail('Accepted tampered ' . key($change));
            } catch (ClientException $e) {
                $this->assertNotInstanceOf(UnknownState::class, $e);
            }
            $this->assertSame($before, $directory->store->load(Directory::LOG));
        }
    }

    /**
     * @throws Throwable
     */
    public function testHttpAndWitnessKeysDoNotAuthorizeLogEntries(): void
    {
        $directory = new Directory();
        $directory->add();
        $wrongKey = new Policy(
            Directory::LOG,
            [$directory->witness->getPublicKey()],
            ['W' => $directory->witness->getPublicKey()],
            1,
            $directory->store
        );
        try {
            $responses = [$directory->keys([$directory->key(0)]), $directory->witnesses(), $directory->page()];
            $directory->client($responses, policy: $wrongKey)->fetchPublicKeys(Directory::ALICE);
            $this->fail('Wrong directory key accepted');
        } catch (ClientException $e) {
            $this->assertStringContainsString('directory signature', $e->getMessage());
            $this->assertNull($directory->store->load(Directory::LOG));
        }
        $this->expectException(UnknownState::class);
        (new ReadOnlyClient(Directory::LOG, $directory->http->getPublicKey()))
            ->fetchPublicKeys(Directory::ALICE);
    }

    /**
     * @throws Throwable
     */
    public function testDetailChecksRevocationFieldsIdentifierAndMembership(): void
    {
        $directory = new Directory();
        $directory->add();
        $row = $directory->key(0) + ['actor-id' => Directory::ALICE, 'revoked' => null, 'revoke-root' => null];
        $id = $row['key-id'];
        $client = $directory->client([
            $directory->signed('actor/key-info', $row),
            $directory->witnesses(),
            $directory->page(),
        ]);
        $key = $client->fetchPublicKeyByID(Directory::ALICE, $id);
        $this->assertSame($directory->alice->getPublicKey()->getBytes(), $key->publicKey->getBytes());
        $this->assertSame($row['record-root'], $key->recordRoot);
        foreach ([
            ['revoke-root' => ''],
            ['revoked' => (string) time()],
            ['key-id' => Base64UrlSafe::encodeUnpadded(random_bytes(32))],
        ] as $change) {
            try {
                $directory->client([$directory->signed('actor/key-info', $change + $row)])
                    ->fetchPublicKeyByID(Directory::ALICE, $id);
                $this->fail('Invalid detail accepted');
            } catch (ClientException $e) {
                $this->assertStringContainsString('detail response', $e->getMessage());
            }
        }
    }

    /**
     * @throws Throwable
     */
    public function testAdmissionRequiresCorrectSignerAndRecentPrefix(): void
    {
        $directory = new Directory();
        $directory->add();
        $client = $directory->client([
            $directory->keys([$directory->key(0)]),
            $directory->witnesses(),
            $directory->page(),
        ]);
        $client->lookupPublicKeys(Directory::ALICE);
        $saved = $directory->store->load(Directory::LOG);
        $directory->add($this->serverKey);
        try {
            $client = $directory->client([
                $directory->keys([$directory->key(0), $directory->key(1)]),
                $directory->witnesses(),
                $directory->page(1),
            ]);
            $client->lookupPublicKeys(Directory::ALICE);
            $this->fail('Second self-signed enrollment accepted');
        } catch (ClientException $e) {
            $this->assertStringContainsString('authorized signer', $e->getMessage());
            $this->assertSame($saved, $directory->store->load(Directory::LOG));
        }

        $directory = new Directory();
        $directory->add();
        $directory->append('Fireproof', ['actor' => Directory::ALICE], recent: Wire::FIRST);
        $this->expectException(ClientException::class);
        $this->expectExceptionMessage('admission root');
        $client = $directory->client([
            $directory->keys([$directory->key(0)]),
            $directory->witnesses(),
            $directory->page(),
        ]);
        $client->lookupPublicKeys(Directory::ALICE);
    }

    /**
     * @throws Throwable
     */
    public function testMissingDisclosureWrongCommitmentAndMissingContinuity(): void
    {
        $directory = new Directory();
        $directory->add();
        $original = $directory->history[0]['message'];
        $directory->history[0]['message'] = null;
        $unknown = $directory->page();
        $directory->history[0]['message'] = $original;
        $directory->history[0]['message']['message']['actor'] = Directory::BOB;
        $cases = [
            [$unknown, UnknownState::class],
            [$directory->page(1), UnknownState::class],
            [$directory->page(), ClientException::class],
        ];

        foreach ($cases as [$page, $expectedException]) {
            try {
                $client = $directory->client([$directory->keys([]), $directory->witnesses(), $page]);
                $client->fetchPublicKeys(Directory::ALICE);
                $this->fail('Incomplete history produced absence');
            } catch (ClientException $e) {
                $this->assertSame($expectedException, $e::class);
                $this->assertNull($directory->store->load(Directory::LOG));
            }
        }
    }
}

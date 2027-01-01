<?php
declare(strict_types=1);
namespace FediE2EE\PKD\Verification;

use FediE2EE\PKD\Crypto\Enums\ProtocolVersion;
use FediE2EE\PKD\Crypto\Exceptions\InputException;
use FediE2EE\PKD\Crypto\Exceptions\NotImplementedException;
use FediE2EE\PKD\Crypto\Merkle\{
    InclusionProof,
    Tree
};
use FediE2EE\PKD\Exceptions\ClientException;
use SodiumException;
use stdClass;
use function array_is_list, count, hash_equals, is_array;

final readonly class Head
{
    /**
     * @throws ClientException
     */
    public function __construct(public int $size, public string $root)
    {
        Wire::root($root);
        if ($size < 0) {
            throw new ClientException('Tree size cannot be negative');
        }
        if ($root === Wire::FIRST) {
            throw new ClientException('The first-message sentinel is not a tree root');
        }
        if ($size === 0) {
            if ($root !== Wire::EMPTY) {
                throw new ClientException('Incorrect empty tree root');
            }
        } elseif ($root === Wire::EMPTY) {
            throw new ClientException('Nonempty tree has the empty tree root');
        }
    }

    /**
     * @throws ClientException
     */
    public static function parse(stdClass $body): self
    {
        return new self(
            Wire::coordinate($body, 'tree-size'),
            Wire::field($body, 'merkle-root')
        );
    }

    public function equals(self $other): bool
    {
        if ($this->size !== $other->size) {
            return false;
        }
        return hash_equals($this->root, $other->root);
    }

    /**
     * @throws ClientException
     */
    public function checkPrevious(self $previous): void
    {
        if ($this->size < $previous->size) {
            throw new ClientException('Directory rollback');
        }
        if ($this->size > $previous->size) {
            return;
        }
        if ($this->root !== $previous->root) {
            throw new ClientException('Directory returned a conflicting head at the same size');
        }
    }

    /**
     * @throws ClientException
     * @throws InputException
     * @throws NotImplementedException
     * @throws SodiumException
     */
    public function inclusion(stdClass $row, string $recordRoot): int
    {
        $index = Wire::coordinate($row, 'leaf-index');
        /** @var mixed $proof */
        $proof = $row->{'inclusion-proof'} ?? null;
        if (!$this->equals(self::parse($row))) {
            throw new ClientException('Proof and lookup have different heads');
        }
        if ($index >= $this->size) {
            throw new ClientException('Leaf index is outside the tree');
        }
        if (!is_array($proof)) {
            throw new ClientException('Expected an inclusion proof array');
        }
        if (!array_is_list($proof)) {
            throw new ClientException('Expected a list of proof nodes');
        }
        if (count($proof) > 63) {
            throw new ClientException('Inclusion proof exceeds the maximum depth');
        }
        $path = ProtocolVersion::V1->decodeMerklePath($proof);
        $tree = new Tree();
        $leaf = $tree->hashLeaf(Wire::bytes(Wire::field($row, 'entry'), 2484));
        if (!$tree->verifyLeafHash(Wire::root($this->root), $leaf, $this->size, new InclusionProof($index, $path))) {
            throw new ClientException('Inclusion proof verification failed');
        }
        $last = $this->size - 1;
        $position = $index;
        foreach ($path as $sibling) {
            if (($position & 1) === 1) {
                $leaf = $tree->hashNode($sibling, $leaf);
            } elseif ($position === $last) {
                // At the right edge, skip levels where this node had no sibling.
                $leaf = $tree->hashNode($sibling, $leaf);
                while ($position > 0) {
                    if (($position & 1) === 1) {
                        break;
                    }
                    $position >>= 1;
                    $last >>= 1;
                }
            }
            $position >>= 1;
            $last >>= 1;
        }
        if (!hash_equals(Wire::root($recordRoot), $leaf)) {
            throw new ClientException('Incorrect record-root for entry position');
        }
        return $index;
    }
}

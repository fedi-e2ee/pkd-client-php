<?php
declare(strict_types=1);
namespace FediE2EE\PKD\Tests\Values;

use FediE2EE\PKD\Values\AuxData;
use FediE2EE\PKD\Values\VerifiedAuxData;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\TestCase;

#[CoversClass(VerifiedAuxData::class)]
#[CoversClass(AuxData::class)]
#[Group('unit')]
class VerifiedAuxDataTest extends TestCase
{
    public function testConstructorAndReadonlyProperties(): void
    {
        $auxData = new AuxData(
            type: 'test-type',
            data: 'test-data',
            id: 'aux-001',
            actor: 'https://example.com/users/alice'
        );
        $merkleRoot = 'pkd-mr-v1:test-root';
        $leafIndex = 7;

        $verified = new VerifiedAuxData(
            auxData: $auxData,
            merkleRoot: $merkleRoot,
            leafIndex: $leafIndex,
            actor: 'https://example.com/users/alice',
            logUrl: 'https://pkd.test',
            treeSize: 50,
            recordRoot: 'pkd-mr-v1:test-root',
            enrolledBy: 'https://example.com/users/alice',
        );

        $this->assertSame($auxData, $verified->auxData);
        $this->assertSame($merkleRoot, $verified->merkleRoot);
        $this->assertSame($leafIndex, $verified->leafIndex);
    }

    public function testAuxDataFieldsAccessible(): void
    {
        $auxData = new AuxData(
            type: 'my-type',
            data: 'my-data',
            id: 'aux-003',
            actor: 'https://example.com/users/charlie'
        );

        $verified = new VerifiedAuxData(
            auxData: $auxData,
            merkleRoot: 'pkd-mr-v1:root',
            leafIndex: 3,
            actor: 'https://example.com/users/alice',
            logUrl: 'https://pkd.test',
            treeSize: 50,
            recordRoot: 'pkd-mr-v1:test-root',
            enrolledBy: 'https://example.com/users/alice',
        );

        $this->assertSame('my-type', $verified->auxData->type);
        $this->assertSame('my-data', $verified->auxData->data);
        $this->assertSame('aux-003', $verified->auxData->id);
        $this->assertSame(
            'https://example.com/users/charlie',
            $verified->auxData->actor
        );
    }
}

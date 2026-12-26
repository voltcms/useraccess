<?php

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use InStacks\UserAccess\StoredDocument;

class StoredDocumentTest extends TestCase
{
    public function testMissingAttributesGiveTheDefault(): void
    {
        $document = new StoredDocument([]);

        $this->assertFalse($document->has('name'));
        $this->assertSame('default', $document->string('name', 'default'));
        $this->assertSame(7, $document->integer('name', 7));
        $this->assertTrue($document->boolean('name', true));
        $this->assertNull($document->optionalBoolean('name', null));
        $this->assertSame(['a'], $document->strings('name', ['a']));
    }

    public function testScalarsOfAnotherTypeAreConverted(): void
    {
        $document = new StoredDocument(['text' => 12, 'number' => '34', 'flag' => 1]);

        $this->assertSame('12', $document->string('text', ''));
        $this->assertSame(34, $document->integer('number', 0));
        $this->assertTrue($document->boolean('flag', false));
        $this->assertTrue($document->optionalBoolean('flag', null));
    }

    #[DataProvider('unusable')]
    public function testAnUnusableValueIsAnError(string $method, mixed $value, mixed $default): void
    {
        $this->expectExceptionMessage('EXCEPTION_INVALID_TYPE');
        (new StoredDocument(['name' => $value]))->$method('name', $default);
    }

    public static function unusable(): array
    {
        return [
            'a list as text' => ['string', ['a'], ''],
            'null as text' => ['string', null, ''],
            'an object as a number' => ['integer', ['a' => 1], 0],
            'text as a list' => ['strings', 'a', []],
            'a list in a list' => ['strings', [['a']], []],
        ];
    }

}

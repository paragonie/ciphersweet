<?php
namespace ParagonIE\CipherSweet\Tests;

use Exception;
use JsonException;
use ParagonIE\CipherSweet\AAD;
use ParagonIE\CipherSweet\Backend\BoringCrypto;
use ParagonIE\CipherSweet\CipherSweet;
use ParagonIE\CipherSweet\EncryptedJsonField;
use ParagonIE\CipherSweet\EncryptedMultiRows;
use ParagonIE\CipherSweet\Exception\ArrayKeyException;
use ParagonIE\CipherSweet\Exception\CipherSweetException;
use ParagonIE\CipherSweet\Exception\CryptoOperationException;
use ParagonIE\CipherSweet\Exception\InvalidAADException;
use ParagonIE\CipherSweet\Exception\InvalidCiphertextException;
use ParagonIE\CipherSweet\Exception\JsonMapException;
use ParagonIE\CipherSweet\JsonFieldMap;
use ParagonIE\CipherSweet\KeyProvider\StringProvider;
use ParagonIE\ConstantTime\Hex;
use PHPUnit\Framework\Attributes\BeforeClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;
use SodiumException;

/**
 * @psalm-suppress
 */
class EncryptedJsonFieldTest extends TestCase
{
    use CreatesEngines;

    /**
     * @var CipherSweet $fipsEngine
     */
    protected $fipsEngine;

    /**
     * @var CipherSweet $boringEngine
     */
    protected $boringEngine;

    /**
     * @var CipherSweet $fipsRandom
     */
    protected $fipsRandom;

    /**
     * @var CipherSweet $boringRandom
     */
    protected $boringRandom;

    /**
     * @before
     *
     * @throws ArrayKeyException
     * @throws CryptoOperationException
     * @throws Exception
     */
    #[BeforeClass]
    public function before()
    {
        $this->fipsEngine = $this->createFipsEngine('4e1c44f87b4cdf21808762970b356891db180a9dd9850e7baf2a79ff3ab8a2fc');
        $this->boringEngine = $this->createBoringEngine('4e1c44f87b4cdf21808762970b356891db180a9dd9850e7baf2a79ff3ab8a2fc');

        $this->fipsRandom = $this->createFipsEngine();
        $this->boringRandom = $this->createBoringEngine();
    }

    /**
     * @throws Exception
     */
    public static function engineProvider(): array
    {

        $fipsEngine = self::createFipsEngine('4e1c44f87b4cdf21808762970b356891db180a9dd9850e7baf2a79ff3ab8a2fc');
        $boringEngine = self::createBoringEngine('4e1c44f87b4cdf21808762970b356891db180a9dd9850e7baf2a79ff3ab8a2fc');

        $fipsRandom = self::createFipsEngine();
        $boringRandom = self::createBoringEngine();
        return [
            [$fipsEngine],
            [$fipsRandom],
            [$boringEngine],
            [$boringRandom]
        ];
    }

    /**
     * @dataProvider engineProvider
     * @throws Exception
     */
    #[DataProvider("engineProvider")]
    public function testDeriveKey(CipherSweet $engine)
    {
        $ejf = new EncryptedJsonField(
            $engine->getBackend(),
            $engine->getFieldSymmetricKey('table_name', 'field_name'),
            new JsonFieldMap()
        );

        $key1 = Hex::encode($ejf->deriveKey('$666f6f.$626172')->getRawKey());
        $key2 = Hex::encode($ejf->deriveKey('$626172.$62617a')->getRawKey());
        $this->assertNotSame($key1, $key2);

        $ejf2 = new EncryptedJsonField(
            $engine->getBackend(),
            $engine->getFieldSymmetricKey('table_name', 'different_field'),
            new JsonFieldMap()
        );

        $key3 = Hex::encode($ejf2->deriveKey('$666f6f.$626172')->getRawKey());
        $key4 = Hex::encode($ejf2->deriveKey('$626172.$62617a')->getRawKey());
        $this->assertNotSame($key3, $key4);

        $this->assertNotSame($key1, $key3);
        $this->assertNotSame($key2, $key4);
    }

    /**
     * @dataProvider engineProvider
     *
     * @throws CipherSweetException
     * @throws JsonMapException
     * @throws SodiumException
     * @throws Exception
     */
    #[DataProvider("engineProvider")]
    public function testFieldEncryption(CipherSweet $engine)
    {
        $map = (new JsonFieldMap())
            ->addTextField(['name'])
            ->addBooleanField(['active'])
            ->addIntegerField(['age'])
            ->addFloatField(['latitude'])
            ->addFloatField(['longitude']);

        $ejf = new EncryptedJsonField(
            $engine->getBackend(),
            $engine->getKeyProvider()->getSymmetricKey(),
            $map
        );

        $plaintext = $this->getDummyPlaintext();
        $encrypted = $ejf->encryptJson($plaintext);

        $encArray = json_decode($encrypted, true);
        $prefix = $engine->getBackend()->getPrefix();

        $this->assertStringStartsNotWith($prefix, $encArray['id'], 'id should not be encrypted');
        $this->assertStringStartsWith($prefix, $encArray['name'], 'field "name" should be encrypted');
        $this->assertStringStartsWith($prefix, $encArray['active'], 'field "active" should be encrypted');
        $this->assertStringStartsWith($prefix, $encArray['age'], 'field "age" should be encrypted');
        $this->assertStringStartsWith($prefix, $encArray['latitude'], 'field "latitude" should be encrypted');
        $this->assertStringStartsWith($prefix, $encArray['longitude'], 'field "longitude" should be encrypted');

        $decrypted = $ejf->decryptJson($encrypted);

        $this->assertEquals($plaintext['name'], $decrypted['name']);
        $this->assertEquals($plaintext['active'], $decrypted['active']);
        $this->assertEquals($plaintext['age'], $decrypted['age']);
        $this->assertEqualsWithDelta($plaintext['latitude'], $decrypted['latitude'], 0.00000001);
        $this->assertEqualsWithDelta($plaintext['longitude'], $decrypted['longitude'], 0.00000001);
    }

    /**
     * @dataProvider engineProvider
     *
     * @throws CipherSweetException
     * @throws CryptoOperationException
     * @throws Exception
     */
    #[DataProvider("engineProvider")]
    public function testEncryptWithAAD(CipherSweet $engine)
    {
        $map = (new JsonFieldMap())
            ->addTextField('name')
            ->addBooleanField('active')
            ->addIntegerField('age');
        $ejf = EncryptedJsonField::create($engine, $map, 'table', 'extra');

        $plaintext = $this->getDummyPlaintext();

        $encrypted = $ejf->encryptJson($plaintext, $plaintext['customer']);
        $this->assertNotSame($encrypted, $plaintext, 'Encryption did nothing');
        $decrypted = $ejf->decryptJson($encrypted, $plaintext['customer']);
        $this->assertSame($plaintext, $decrypted, 'Decryption unsuccessful');

        // No AAD: fail
        $this->expectException(InvalidCiphertextException::class);
        $ejf->decryptJson($encrypted);
        $this->fail("The previous decryptJson() call should have thrown an exception.");
    }

    /**
     * @dataProvider engineProvider
     *
     * @throws CipherSweetException
     * @throws CryptoOperationException
     * @throws Exception
     */
    #[DataProvider("engineProvider")]
    public function testStrictMode(CipherSweet $engine)
    {
        $map = (new JsonFieldMap())
            ->addTextField('name')
            ->addBooleanField('active')
            ->addIntegerField('age');

        $ejf = EncryptedJsonField::create($engine, $map, 'table', 'extra');

        // Set strict mode to OFF
        $ejf->setStrictMode(false);

        $plaintext = $this->getDummyPlaintext();
        $encArray = json_decode($ejf->encryptJson($plaintext), true);

        // Verify that we successfully encrypted the fields:
        $this->assertNotSame($plaintext['name'], $encArray['name']);
        $this->assertNotSame($plaintext['active'], $encArray['active']);
        $this->assertNotSame($plaintext['age'], $encArray['age']);

        // Remove an item
        unset($encArray['age']);
        $encrypted = json_encode($encArray);

        // Verify that we can decrypt with strict mode turned off
        $decrypted = $ejf->decryptJson($encrypted);
        $this->assertArrayNotHasKey('age', $decrypted);
        $this->assertSame($plaintext['name'], $decrypted['name']);
        $this->assertSame($plaintext['active'], $decrypted['active']);

        // Now turn strict mode back on and let the exceptions fly
        $ejf->setStrictMode(true);
        $this->expectException(CipherSweetException::class);
        $ejf->decryptJson($encrypted);
        $this->fail("The previous call to decryptJSON() should have failed");
    }

    /**
     * @dataProvider engineProvider
     *
     * @throws CipherSweetException
     * @throws CryptoOperationException
     * @throws JsonMapException
     * @throws SodiumException
     * @throws Exception
     */
    #[DataProvider("engineProvider")]
    public function testUnhappyPath(CipherSweet $engine)
    {
        $map = (new JsonFieldMap())
            ->addTextField(['name'])
            ->addBooleanField(['active'])
            ->addIntegerField(['age'])
            ->addFloatField(['latitude'])
            ->addFloatField(['longitude']);

        $ejf = new EncryptedJsonField(
            $engine->getBackend(),
            $engine->getKeyProvider()->getSymmetricKey(),
            $map
        );

        $plaintext = $this->getDummyPlaintext();
        $encrypted = $ejf->encryptJson($plaintext);

        $encArray = json_decode($encrypted, true);
        $copy = $encArray;

        // Let's swap two fields
        $copy['active'] = $encArray['age'];
        $copy['age'] = $encArray['active'];

        // Attempt decryption
        $this->expectException(InvalidCiphertextException::class);
        $ejf->decryptJson(json_encode($copy));

        $this->fail("Expected exception was not thrown");
    }

    /**
     * @throws Exception
     */
    private function getDummyPlaintext()
    {
        return [
            'id' => 12345,
            'customer' => bin2hex(random_bytes(8)),
            'name' => 'foo',
            'active' => (random_int(0, 1) === 1),
            'age' => random_int(18,100),
            'latitude' => 37.2431,
            'longitude' => 115.7930
        ];
    }

    /**
     * @throws ArrayKeyException
     * @throws CipherSweetException
     * @throws CryptoOperationException
     * @throws InvalidCiphertextException
     * @throws JsonException
     * @throws JsonMapException
     * @throws SodiumException
     */
    public function testAutomaticBinding(): void
    {
        $engine = new CipherSweet(new StringProvider(str_repeat('K', 32)), new BoringCrypto());
        $rows = (new EncryptedMultiRows($engine, false, true))
            ->setPrimaryKeyColumnName('records', 'id');
        $rows->addJsonField('records', 'payload', (new JsonFieldMap())->addTextField(['secret']));
        $plain = ['records' => ['id' => 1001, 'payload' => ['secret' => 'synthetic secret']]];
        $encrypted = $rows->encryptManyRows($plain);
        self::assertSame($plain, $rows->decryptManyRows($encrypted));
        $mapped = json_decode($encrypted['records']['payload'], true, 512, JSON_THROW_ON_ERROR);
        self::assertNotSame('synthetic secret', $mapped['secret']);
        $changed = $encrypted;
        $changed['records']['id'] = 1002;
        self::assertSame($encrypted['records']['payload'], $changed['records']['payload']);
        $restored = $changed;
        $restored['records']['id'] = 1001;
        self::assertSame($encrypted, $restored);
        $this->expectException(InvalidCiphertextException::class);
        try {
            $rows->decryptManyRows($changed);
        } catch (InvalidCiphertextException $exception) {
            self::assertInstanceOf(\SodiumException::class, $exception->getPrevious());
            throw $exception;
        }
    }

    #[TestWith([true])]
    #[TestWith([false])]
    /**
     * @throws Exception
     */
    public function testDirectJsonRejectsUnresolvedAAD(bool $encrypt): void
    {
        $engine = new CipherSweet(new StringProvider(str_repeat('K', 32)), new BoringCrypto());
        $map = (new JsonFieldMap())->addTextField(['secret']);
        $json = EncryptedJsonField::create($engine, $map, 'records', 'payload');
        $aad = new AAD(['tenant_id']);

        $this->expectException(InvalidAADException::class);
        if ($encrypt) {
            $json->encryptJson(['secret' => 'message'], $aad);
        } else {
            $json->decryptJson('{"secret":null}', $aad);
        }
    }
}

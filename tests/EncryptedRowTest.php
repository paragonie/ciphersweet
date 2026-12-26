<?php
namespace ParagonIE\CipherSweet\Tests;

use Exception;
use ParagonIE\CipherSweet\Backend\{
    BoringCrypto,
    FIPSCrypto,
    ModernCrypto
};
use ParagonIE\CipherSweet\{
    AAD,
    BlindIndex,
    CipherSweet,
    EncryptedRow,
    JsonFieldMap,
    Tests\TestEnums\TestBackedEnum,
    Tests\TestEnums\TestUnitEnum};
use ParagonIE\CipherSweet\Exception\{
    ArrayKeyException,
    BlindIndexNotFoundException,
    CipherSweetException,
    CryptoOperationException,
    InvalidAADException,
    InvalidCiphertextException
};
use ParagonIE\CipherSweet\Transformation\LastFourDigits;
use ParagonIE\ConstantTime\Binary;
use PHPUnit\Framework\Attributes\BeforeClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;
use ParagonIE\CipherSweet\Tests\Transformation\FirstInitialLastName;
use Random\RandomException;
use SodiumException;

/**
 * Class EncryptedRowTest
 * @package ParagonIE\CipherSweet\Tests
 */
class EncryptedRowTest extends TestCase
{
    use CreatesEngines;

    /**
     * @var CipherSweet $fipsEngine
     */
    protected CipherSweet $fipsEngine;

    /**
     * @var CipherSweet $naclEngine
     */
    protected CipherSweet $naclEngine;

    /**
     * @var CipherSweet $naclEngine
     */
    protected CipherSweet $brngEngine;

    /**
     * @var CipherSweet $fipsRandom
     */
    protected CipherSweet $fipsRandom;

    /**
     * @var CipherSweet $naclRandom
     */
    protected CipherSweet $naclRandom;

    /**
     * @var CipherSweet $naclRandom
     */
    protected CipherSweet $brngRandom;

    /**
     * @before
     * @throws CryptoOperationException
     * @throws Exception
     */
    #[BeforeClass]
    public function before(): void
    {
        $this->fipsEngine = $this->createFipsEngine('4e1c44f87b4cdf21808762970b356891db180a9dd9850e7baf2a79ff3ab8a2fc');
        $this->naclEngine = $this->createModernEngine('4e1c44f87b4cdf21808762970b356891db180a9dd9850e7baf2a79ff3ab8a2fc');
        $this->brngEngine = $this->createBoringEngine('4e1c44f87b4cdf21808762970b356891db180a9dd9850e7baf2a79ff3ab8a2fc');

        $this->fipsRandom = $this->createFipsEngine();
        $this->naclRandom = $this->createModernEngine();
        $this->brngRandom = $this->createBoringEngine();
    }

    /**
     * @throws CryptoOperationException
     * @throws RandomException
     * @throws Exception
     */
    public function testConstructorDefaults(): void
    {
        $engine = $this->createBoringEngine();
        $row = new EncryptedRow($engine, 'records');
        $this->assertSame($engine, $row->getEngine());
        $this->assertSame($engine->getBackend(), $row->getBackend());
        $this->assertFalse($row->getTypedIndexes());
        $this->assertTrue($row->getFlatIndexes());
        $this->assertFalse($row->getPermitEmpty());
        $this->assertSame([], $row->listEncryptedFields());
        $this->assertSame([], $row->getCompoundIndexObjects());
    }

    /**
     * @throws CipherSweetException
     * @throws CryptoOperationException
     * @throws RandomException
     * @throws Exception
     */
    public function testCompoundIndexFactoryDefaults(): void
    {
        $row = new EncryptedRow($this->createBoringEngine(), 'records');
        $slow = $row->createCompoundIndex('slow');
        $fast = $row->createFastCompoundIndex('fast');
        $this->assertSame(['slow' => $slow, 'fast' => $fast], $row->getCompoundIndexObjects());
        foreach ([$slow, $fast] as $index) {
            $this->assertSame([], $index->getColumns());
            $this->assertSame(256, $index->getFilterBitLength());
            $this->assertSame([], $index->getHashConfig());
        }
        $this->assertSame('slow', $slow->getName());
        $this->assertFalse($slow->getFastHash());
        $this->assertSame('fast', $fast->getName());
        $this->assertInstanceOf(\ParagonIE\CipherSweet\FastCompoundIndex::class, $fast);
        $this->assertTrue($fast->getFastHash());
    }

    /**
     * @throws CipherSweetException
     * @throws CryptoOperationException
     * @throws RandomException
     * @throws Exception
     */
    public function testCompoundIndexFactoryConfiguration(): void
    {
        $row = new EncryptedRow($this->createBoringEngine(), 'records');
        $slow = $row->createCompoundIndex(
            'configured',
            ['first', 'last'],
            128,
            false,
            ['opslimit' => 5]
        );
        $fast = $row->createFastCompoundIndex('fast', ['first', 'last'], 128, ['opslimit' => 5]);
        foreach ([$slow, $fast] as $index) {
            $this->assertSame(['first', 'last'], $index->getColumns());
            $this->assertSame(128, $index->getFilterBitLength());
            $this->assertSame(['opslimit' => 5], $index->getHashConfig());
        }
        $this->assertFalse($slow->getFastHash());
        $this->assertTrue($fast->getFastHash());
        $this->assertSame(['configured' => $slow, 'fast' => $fast], $row->getCompoundIndexObjects());
    }

    /**
     * @throws Exception
     */
    public function testConstructor(): void
    {
        if (empty($this->brngEngine)) {
            $this->before();
        }
        $encRow = new EncryptedRow($this->brngEngine, 'test', true);
        $this->assertTrue($encRow->getTypedIndexes(), 'Constructor argument not handled correctly');
        $this->assertFalse($encRow->getFlatIndexes(), 'Constructor argument not handled correctly');
        $this->assertInstanceOf(CipherSweet::class, $encRow->getEngine(), 'Impossible');
        $this->assertFalse($encRow->getPermitEmpty(), 'Regression: Default value of permitEmpty has changed');
    }

    /**
     * @throws ArrayKeyException
     * @throws CipherSweetException
     * @throws CryptoOperationException
     * @throws InvalidCiphertextException
     * @throws SodiumException
     * @throws Exception
     */
    public function testSimpleEncrypt(): void
    {
        if (empty($this->fipsRandom)) {
            $this->before();
        }
        $eF = (new EncryptedRow($this->fipsRandom, 'contacts'));
        $eM = (new EncryptedRow($this->naclRandom, 'contacts'));
        $eB = (new EncryptedRow($this->brngRandom, 'contacts'));
        $eF->addTextField('message');
        $eM->addTextField('message');
        $eB->addTextField('message');

        $message = 'This is a test message: ' . \random_bytes(16);
        $row     = [
            'message' => $message
        ];

        $fCipher = $eF->encryptRow($row);
        $mCipher = $eM->encryptRow($row);
        $bCipher = $eB->encryptRow($row);

        $this->assertSame(
            FIPSCrypto::MAGIC_HEADER,
            Binary::safeSubstr($fCipher['message'], 0, 5)
        );
        $this->assertSame(
            ModernCrypto::MAGIC_HEADER,
            Binary::safeSubstr($mCipher['message'], 0, 5)
        );
        $this->assertSame(
            BoringCrypto::MAGIC_HEADER,
            Binary::safeSubstr($bCipher['message'], 0, 5)
        );

        $this->assertSame($row, $eB->decryptRow($bCipher));
        $this->assertSame($row, $eF->decryptRow($fCipher));
        $this->assertSame($row, $eM->decryptRow($mCipher));
    }

    /**
     * @throws ArrayKeyException
     * @throws CryptoOperationException
     * @throws SodiumException
     * @throws Exception
     */
    public function testEncryptWithAAD(): void
    {
        if (empty($this->fipsRandom)) {
            $this->before();
        }
        $eFwithout = (new EncryptedRow($this->fipsRandom, 'contacts'));
        $eMwithout = (new EncryptedRow($this->naclRandom, 'contacts'));
        $eFwithout->addTextField('message');
        $eMwithout->addTextField('message');

        $eF = (new EncryptedRow($this->fipsRandom, 'contacts'));
        $eM = (new EncryptedRow($this->naclRandom, 'contacts'));
        $eF->addTextField('message', 'id');
        $eM->addTextField('message', 'id');

        $message = 'This is a test message: ' . \random_bytes(16);
        $row     = [
            'id' => 123,
            'message' => $message
        ];
        $row2     = [
            'id' => 124,
            'message' => $message
        ];

        $fCipher = $eF->encryptRow($row);
        $mCipher = $eM->encryptRow($row);
        $fCipher2 = $eF->encryptRow($row2);
        $mCipher2 = $eM->encryptRow($row2);
        $fCipherWithAD = $eFwithout->encryptRow($row);
        $mCipherWithAD = $eMwithout->encryptRow($row);
        $fCipherWithAD2 = $eFwithout->encryptRow($row2);
        $mCipherWithAD2 = $eMwithout->encryptRow($row2);


        try {
            $eF->decryptRow($fCipherWithAD);
            $this->fail('AAD was permitted when ciphertext had none');
        } catch (\Exception $ex) {
            $this->assertInstanceOf(InvalidCiphertextException::class, $ex);
        }
        if (PHP_VERSION_ID !== 70300) { // PHP bug #77297
            try {
                $eM->decryptRow($mCipherWithAD);
                $this->fail('AAD was permitted when ciphertext had none');
            } catch (\Exception $ex) {
                $this->assertInstanceOf('SodiumException', $ex);
            }
        }

        try {
            $eFwithout->decryptRow($fCipher);
            $this->fail('AAD stripping was permitted');
        } catch (\Exception $ex) {
            $this->assertInstanceOf(InvalidCiphertextException::class, $ex);
        }
        if (PHP_VERSION_ID !== 70300) { // PHP bug #77297
            try {
                $eMwithout->decryptRow($mCipher);
                $this->fail('AAD stripping was permitted');
            } catch (\Exception $ex) {
                $this->assertInstanceOf('SodiumException', $ex);
            }
        }
        try {
            $fCipher2['id'] = $row['id'];
            $eFwithout->decryptRow($fCipher2);
            $this->fail('AAD stripping was permitted');
        } catch (\Exception $ex) {
            $this->assertInstanceOf(InvalidCiphertextException::class, $ex);
        }
        if (PHP_VERSION_ID !== 70300) { // PHP bug #77297
            try {
                $mCipher2['id'] = $row['id'];
                $eMwithout->decryptRow($mCipher2);
                $this->fail('AAD stripping was permitted');
            } catch (\Exception $ex) {
                $this->assertInstanceOf('SodiumException', $ex);
            }
        }
        try {
            $fCipherWithAD2['id'] = $row['id'];
            $eF->decryptRow($fCipherWithAD2);
            $this->fail('AAD stripping was permitted');
        } catch (\Exception $ex) {
            $this->assertInstanceOf(InvalidCiphertextException::class, $ex);
        }
        if (PHP_VERSION_ID !== 70300) { // PHP bug #77297
            try {
                $mCipherWithAD2['id'] = $row['id'];
                $eM->decryptRow($mCipherWithAD2);
                $this->fail('AAD stripping was permitted');
            } catch (\Exception $ex) {
                $this->assertInstanceOf('SodiumException', $ex);
            }
        }
    }

    /**
     * @throws ArrayKeyException
     * @throws BlindIndexNotFoundException
     * @throws CryptoOperationException
     * @throws SodiumException
     * @throws Exception
     */
    public function testGetIndexFromPartialInfo(): void
    {
        if (empty($this->fipsEngine)) {
            $this->before();
        }
        $row = [
            'ssn' => '123-45-6789',
            'hivstatus' => true
        ];
        $eF = $this->getExampleRow($this->fipsEngine, true);
        $eF
            ->setFlatIndexes(true)
            ->addTextField('extraneous'); // We aren't providing this one in $row.

        $indexes = $eF->getAllBlindIndexes($row);
        $this->assertEquals('a88e74ada916ab9b', $indexes['contact_ssn_last_four']);
        $this->assertEquals('9c3d53214ab71d7f', $indexes['contact_ssnlast4_hivstatus']);

        $this->assertSame(
            'a88e74ada916ab9b',
            $eF->getBlindIndex('contact_ssn_last_four', $row)
        );

        if (\ParagonIE_Sodium_Compat::crypto_pwhash_is_available()) {
            $eM = $this->getExampleRow($this->naclEngine, true);
            $eM
                ->setFlatIndexes(true)
                ->addTextField('extraneous'); // We aren't providing this one in $row.

            $indexes = $eM->getAllBlindIndexes($row);
            $this->assertEquals('2acbcd1c7c55c1db', $indexes['contact_ssn_last_four']);
            $this->assertEquals('1b8c1e1f8e122bd3', $indexes['contact_ssnlast4_hivstatus']);
        }
    }

    /**
     * @throws CryptoOperationException
     * @throws ArrayKeyException
     * @throws SodiumException
     * @throws Exception
     */
    public function testGetAllIndexes(): void
    {
        if (empty($this->fipsEngine)) {
            $this->before();
        }
        $row = [
            'extraneous' => 'this is unecnrypted',
            'ssn' => '123-45-6789',
            'hivstatus' => true
        ];
        $eF = $this->getExampleRow($this->fipsEngine, true);
        $indexes = $eF->getAllBlindIndexes($row);
        $this->assertEquals('a88e74ada916ab9b', $indexes['contact_ssn_last_four']);
        $this->assertEquals('9c3d53214ab71d7f', $indexes['contact_ssnlast4_hivstatus']);

        // This doesn't count Compound Indexes, which are defined over rows not fields.
        $objects = $eF->getBlindIndexObjectsForColumn('ssn');
        $this->assertCount(1, $objects);

        $eF->setTypedIndexes(true);
        $indexes = $eF->getAllBlindIndexes($row);
        $this->assertEquals('idlzpypmia6qu', $indexes['contact_ssn_last_four']['type']);
        $this->assertEquals('dozudszz2yu5k', $indexes['contact_ssnlast4_hivstatus']['type']);
        $this->assertEquals('a88e74ada916ab9b', $indexes['contact_ssn_last_four']['value']);
        $this->assertEquals('9c3d53214ab71d7f', $indexes['contact_ssnlast4_hivstatus']['value']);
    }
    /**
     * @throws CryptoOperationException
     * @throws ArrayKeyException
     * @throws SodiumException
     * @throws Exception
     */
    public function testGetAllIndexesFlat(): void
    {
        if (empty($this->fipsEngine)) {
            $this->before();
        }
        $row = [
            'extraneous' => 'this is unecnrypted',
            'ssn' => '123-45-6789',
            'hivstatus' => true
        ];
        $eF = $this->getExampleRow($this->fipsEngine, true);
        $eF->setFlatIndexes(true);

        $indexes = $eF->getAllBlindIndexes($row);
        $this->assertEquals('a88e74ada916ab9b', $indexes['contact_ssn_last_four']);
        $this->assertEquals('9c3d53214ab71d7f', $indexes['contact_ssnlast4_hivstatus']);

        $this->assertEquals(
            'xbobk6kf7kqcm',
            $eF->getBlindIndexType('contacts', 'contact_ssn_last_four')
        );
        $this->assertEquals(
            'dozudszz2yu5k',
            $eF->getCompoundIndexType('contact_ssnlast4_hivstatus')
        );
    }

    /**
     * @throws ArrayKeyException
     * @throws CipherSweetException
     * @throws CryptoOperationException
     * @throws SodiumException
     * @throws Exception
     */
    public function testEncrypt(): void
    {
        if (empty($this->fipsRandom)) {
            $this->before();
        }
        $row = [
            'extraneous' => 'this is unecnrypted',
            'ssn' => '123-45-6789',
            'hivstatus' => true
        ];
        $eF = $this->getExampleRow($this->fipsRandom, true);
        $eM = $this->getExampleRow($this->naclRandom, true);
        $eB = $this->getExampleRow($this->naclRandom, true);

        /** @var EncryptedRow $engine */
        foreach ([$eM, $eF, $eB] as $engine) {
            $store = $engine->encryptRow($row);
            $this->assertSame($store['extraneous'], $row['extraneous']);
            $this->assertNotSame($store['ssn'], $row['ssn']);
            $this->assertNotSame($store['hivstatus'], $row['hivstatus']);
        }
    }

    /**
     * @dataProvider engineProvider
     *
     * @param CipherSweet $engine
     *
     * @throws ArrayKeyException
     * @throws CryptoOperationException
     * @throws CipherSweetException
     * @throws SodiumException
     * @throws Exception
     */
    #[DataProvider("engineProvider")]
    public function testPrepareForStorage(CipherSweet $engine): void
    {
        $typed = $this->getExampleRow($engine, true);
        $flat = $this->getExampleRow($engine, true);
        $typed->setTypedIndexes(true);

        $rows = [
            [
                'ssn' => '111-11-1111',
                'hivstatus' => false
            ],
            [
                'ssn' => '123-45-6789',
                'hivstatus' => false
            ],
            [
                'ssn' => '999-99-6789',
                'hivstatus' => false
            ],
            [
                'ssn' => '123-45-1111',
                'hivstatus' => true
            ],
            [
                'ssn' => '999-99-1111',
                'hivstatus' => true
            ],
            [
                'ssn' => '123-45-6789',
                'hivstatus' => true
            ]
        ];
        foreach ($rows as $row) {
            list($store, $indexes) = $typed->prepareRowForStorage($row);
            $this->assertTrue(\is_array($store));
            $this->assertTrue(\is_string($store['ssn']));
            $this->assertTrue(\is_string($store['hivstatus']));
            $this->assertNotSame($row['ssn'], $store['ssn']);
            $this->assertNotSame($row['hivstatus'], $store['hivstatus']);
            $this->assertTrue(\is_array($indexes));
            $copy = $indexes;

            list($store, $indexes) = $flat->prepareRowForStorage($row);
            $this->assertTrue(\is_array($store));
            $this->assertTrue(\is_string($store['ssn']));
            $this->assertTrue(\is_string($store['hivstatus']));
            $this->assertNotSame($row['ssn'], $store['ssn']);
            $this->assertNotSame($row['hivstatus'], $store['hivstatus']);
            $this->assertTrue(\is_array($indexes));
            foreach ($copy as $key => $index) {
                $this->assertSame($index['value'], $indexes[$key]);
            }
        }
    }

    /**
     * @param CipherSweet $backend
     * @param bool $longer
     * @param bool $fast
     *
     * @return EncryptedRow
     * @throws Exception
     */
    public function getExampleRow(
        CipherSweet $backend,
        bool $longer = false,
        bool $fast = false
    ): EncryptedRow {
        $row = (new EncryptedRow($backend, 'contacts'))
            ->addTextField('ssn')
            ->addBooleanField('hivstatus');

        $row->addBlindIndex(
            'ssn',
            new BlindIndex(
            // Name (used in key splitting):
                'contact_ssn_last_four',
                // List of Transforms:
                [new LastFourDigits()],
                // Output length (bytes)
                $longer ? 64 : 16,
                $fast
            )
        );
        $row->createCompoundIndex(
            'contact_ssnlast4_hivstatus',
            ['ssn', 'hivstatus'],
            $longer ? 64 : 16,
            $fast
        );
        return $row;
    }

    /**
     * @dataProvider engineProvider
     *
     * @throws ArrayKeyException
     * @throws CryptoOperationException
     * @throws BlindIndexNotFoundException
     * @throws SodiumException
     * @throws Exception
     */
    #[DataProvider("engineProvider")]
    public function testRowTransform(CipherSweet $engine): void
    {
        $row = (new EncryptedRow($engine, 'users'))
            ->addTextField('first_name')
            ->addTextField('last_name');
        $row->addCompoundIndex(
            $row->createCompoundIndex(
                'first_init_last_name',
                ['first_name', 'last_name'],
                64,
                true
            )->addRowTransform(new FirstInitialLastName())
        );
        $this->assertEquals(
            $row->getAllBlindIndexes(['first_name' => 'John', 'last_name' => 'Smith']),
            $row->getAllBlindIndexes(['first_name' => 'Jane', 'last_name' => 'Smith'])
        );
        $this->assertNotEquals(
            $row->getAllBlindIndexes(['first_name' => 'John', 'last_name' => 'Smith']),
            $row->getAllBlindIndexes(['first_name' => 'Ryan', 'last_name' => 'Smith'])
        );
        $this->assertNotEquals(
            $row->getAllBlindIndexes(['first_name' => 'John', 'last_name' => 'Smith']),
            $row->getAllBlindIndexes(['first_name' => 'Jane', 'last_name' => 'Doe'])
        );
        $row->addCompoundIndex($row->createCompoundIndex(
            'full_name',
            ['first_name', 'last_name'],
            64,
            true
        ));
        $this->assertEquals(
            $row->getBlindIndex('first_init_last_name', ['first_name' => 'John', 'last_name' => 'Smith']),
            $row->getBlindIndex('first_init_last_name', ['first_name' => 'Jane', 'last_name' => 'Smith'])
        );
        $this->assertNotEquals(
            $row->getBlindIndex('full_name', ['first_name' => 'John', 'last_name' => 'Smith']),
            $row->getBlindIndex('full_name', ['first_name' => 'Jane', 'last_name' => 'Smith'])
        );
    }

    /**
     * @throws Exception
     */
    public static function engineProvider(): array
    {

        $fipsEngine = self::createFipsEngine('4e1c44f87b4cdf21808762970b356891db180a9dd9850e7baf2a79ff3ab8a2fc');
        $naclEngine = self::createBoringEngine('4e1c44f87b4cdf21808762970b356891db180a9dd9850e7baf2a79ff3ab8a2fc');
        $boringEngine = self::createBoringEngine('4e1c44f87b4cdf21808762970b356891db180a9dd9850e7baf2a79ff3ab8a2fc');

        $fipsRandom = self::createFipsEngine();
        $naclRandom = self::createBoringEngine();
        $boringRandom = self::createBoringEngine();
        return [
            [$fipsEngine],
            [$fipsRandom],
            [$naclEngine],
            [$naclRandom],
            [$boringEngine],
            [$boringRandom]
        ];
    }

    /**
     * @dataProvider engineProvider
     * @throws Exception
     */
    #[DataProvider("engineProvider")]
    public function testJsonField(CipherSweet $engine): void
    {
        $eR = new EncryptedRow($engine, 'foo');
        $eR->addJsonField('bar', new JsonFieldMap());
        $this->assertInstanceOf(JsonFieldMap::class, $eR->getJsonFieldMap('bar'));

        $null = $eR->encryptRow(['bar' => ['test' => true]]);
        $this->assertSame(['bar' => '{"test":true}'], $null);

        $eR->getJsonFieldMap('bar')
            ->addTextField('baz');

        $plaintext = ['bar' => ['baz' => 'abdefg', 'qux' => 1234]];
        $some = $eR->encryptRow($plaintext);
        $array = json_decode($some['bar'], true);
        $this->assertStringStartsWith(
            $engine->getBackend()->getPrefix(),
            $array['baz']
        );
        $this->assertSame(1234, $array['qux']);
        $this->assertSame($plaintext, $eR->decryptRow($some));
    }

    /**
     * @dataProvider engineProvider
     * @throws Exception
     */
    #[DataProvider("engineProvider")]
    public function testFieldsAreNotSwappable(CipherSweet $engine): void
    {
        $eR = new EncryptedRow($engine, 'foo');
        $eR
            ->addOptionalTextField('field1')
            ->addOptionalTextField('field2');

        $plain = ['field1' => 'example', 'field2' => 'message'];
        $encrypted = $eR->encryptRow($plain);
        $swapped = [];
        [$swapped['field1'], $swapped['field2']] = [$encrypted['field2'], $encrypted['field1']];
        // Sanity check: Did we actually swap them?
        $this->assertSame($swapped['field2'], $encrypted['field1']);
        $this->assertSame($swapped['field1'], $encrypted['field2']);

        // Is decryption successful still?
        $decrypted = $eR->decryptRow($encrypted);
        $this->assertSame($plain['field1'], $decrypted['field1']);
        $this->assertSame($plain['field2'], $decrypted['field2']);

        // Okay, let's decryptRow() on the swapped values. This must throw.
        try {
            $eR->decryptRow($swapped);
            $this->fail('Expected decryptRow() to fail.');
        } catch (CipherSweetException|SodiumException) {
        }
    }

    /**
     * @dataProvider engineProvider
     * @throws Exception
     */
    #[DataProvider("engineProvider")]
    public function tesOptionalFields(CipherSweet $engine): void
    {
        $eR = new EncryptedRow($engine, 'foo');
        $eR
            ->addOptionalBooleanField('bar')
            ->addOptionalFloatField('baz')
            ->addOptionalIntegerField('qux')
            ->addOptionalTextField('quux');

        $null = ['bar' => null, 'baz' => null, 'qux' => null, 'quux' => null];
        $encrypted = $eR->encryptRow($null);
        $this->assertSame($null, $encrypted);

        // Boolean fields treat NULl as a value. Optional booleans do not.
        $eR->addBooleanField('testing');
        $null['testing'] = null;
        $encrypted = $eR->encryptRow($null);
        $this->assertNotSame($null, $encrypted);
    }

    /**
     * @dataProvider engineProvider
     * @throws Exception
     */
    #[DataProvider("engineProvider")]
    public function testGuardrailAgainstUnrecoverableData(CipherSweet $engine): void
    {
        $row = (new EncryptedRow($engine, 'users'))
            ->addTextField('first_name', new AAD(['last_name']))
            ->addTextField('last_name');

        $this->expectException(InvalidAADException::class);
        $row->encryptRow(['first_name' => 'Joe', 'last_name' => 'Pesci']);
    }

    /**
     * @throws Exception
     */
    #[TestWith([[]])]
    #[TestWith([['tenant_id' => null]])]
    #[TestWith([['tenant_id' => false]])]
    #[TestWith([['tenant_id' => '']])]
    #[TestWith([['tenant_id' => []]])]
    public function testRowRejectsInvalidAADSource(array $context): void
    {
        $row = (new EncryptedRow(self::createBoringEngine(), 'records'))
            ->addTextField('secret', new AAD(['id', 'tenant_id']));
        $plain = ['id' => 1, 'secret' => 'message'];
        $encrypted = $row->encryptRow($plain + ['tenant_id' => 0]);
        unset($encrypted['tenant_id']);

        try {
            $row->encryptRow($plain + $context);
            $this->fail('Encryption accepted an invalid AAD source');
        } catch (InvalidAADException $e) {
            $this->assertStringContainsString('tenant_id', $e->getMessage());
        }
        $this->expectException(InvalidAADException::class);
        $row->decryptRow($encrypted + $context);
    }

    /**
     * @throws Exception
     */
    public function testConfiguredPrimaryKeyBindsTextFields(): void
    {
        $row = (new EncryptedRow(self::createBoringEngine(), 'records'))
            ->addTextField('secret')
            ->setPrimaryKeyColumnName('id');
        $plain = ['id' => 1, 'secret' => 'message'];
        $encrypted = $row->encryptRow($plain);
        $this->assertSame($plain, $row->decryptRow($encrypted));

        $encrypted['id'] = 2;
        $this->expectException(SodiumException::class);
        $row->decryptRow($encrypted);
    }

    /**
     * @throws Exception
     */
    public function testExplicitPrimaryKeySourceKeepsLegacyEncoding(): void
    {
        $row = (new EncryptedRow(self::createBoringEngine(), 'records'))
            ->setPrimaryKeyColumnName('id')
            ->addTextField('secret', 'id');
        $this->assertSame(
            '42',
            $row->getAADSource('secret')
                ->canonicalize(['id' => 42])
        );
    }

    /**
     * @throws Exception
     */
    public function testLatePrimaryKeyBinding(): void
    {
        $row = (new EncryptedRow(self::createBoringEngine(), 'records'))
            ->addField('secret', aadSource: 'tenant_id', autoBindContext: true)
            ->setPrimaryKeyColumnName('id');
        $this->assertSame(['tenant_id', 'id'], $row->getAADSource('secret')->getFieldNames());

        $row->setPrimaryKeyColumnName('record_id');
        $this->assertSame(['tenant_id', 'record_id'], $row->getAADSource('secret')->getFieldNames());
        $row->setPrimaryKeyColumnName(null);
        $this->expectException(InvalidAADException::class);
        $row->encryptRow(['tenant_id' => 1, 'secret' => 'message']);
    }

    /**
     * @throws Exception
     */
    public function testEncryptedPrimaryKeyIsRejectedEvenWhenPresent(): void
    {
        $row = (new EncryptedRow(self::createBoringEngine(), 'records'))
            ->addTextField('id')
            ->setPrimaryKeyColumnName('id');

        $this->expectException(CipherSweetException::class);
        $row->encryptRow(['id' => '1']);
    }

    /**
     * @dataProvider engineProvider
     * @throws Exception
     */
    #[DataProvider("engineProvider")]
    public function testThrowsIfPrimaryKeyMisconfigured(CipherSweet $engine): void
    {
        $row = (new EncryptedRow($engine, 'users'))
            ->addTextField('user_id')
            ->setPrimaryKeyColumnName('user_id')
            ->addTextField('first_name')
            ->addTextField('last_name');

        $this->expectException(CipherSweetException::class);
        $row->encryptRow(['first_name' => 'Joe', 'last_name' => 'Pesci']);
    }

    /**
     * @dataProvider engineProvider
     * @throws Exception
     */
    #[DataProvider("engineProvider")]
    public function testAadIsPopulated(CipherSweet $engine): void
    {
        $eR = new EncryptedRow($engine, 'inventory');
        $eR->setPrimaryKeyColumnName('item_id')
            ->addOptionalTextField('foo')
            ->addOptionalTextField('bar', AAD::field('item_id'))
            ->addFloatField('baz')
            ->addIntegerField('qux');
        $this->assertInstanceOf(AAD::class, $eR->getAADSource('bar'));
    }

    /**
     * @dataProvider engineProvider
     * @throws Exception
     */
    #[DataProvider("engineProvider")]
    public function testOptionalFieldsMisconfigured(CipherSweet $engine): void
    {
        $eR = new EncryptedRow($engine, 'foo');
        $eR
            ->addOptionalTextField('bar')
            ->addTextField('baz');

        $null = ['bar' => 'bar', 'baz' => null];

        $this->expectExceptionMessage(
            'Received a NULL value for baz, which has a non-optional type. To fix this, try changing the type' .
            ' declaration from Constants::TYPE_TEXT to Constants::TYPE_OPTIONAL_TEXT.'
        );
        $eR->encryptRow($null);
    }

    public function testEnumToScalar(): void
    {
        $this->assertSame('Invalid', EncryptedRow::enumToScalar(TestUnitEnum::Invalid));
        $this->assertSame('Open', EncryptedRow::enumToScalar(TestUnitEnum::Open));
        $this->assertSame('Pending', EncryptedRow::enumToScalar(TestUnitEnum::Pending));
        $this->assertSame('Resolved', EncryptedRow::enumToScalar(TestUnitEnum::Resolved));

        $this->assertSame('red', EncryptedRow::enumToScalar(TestBackedEnum::Red));
        $this->assertSame('green', EncryptedRow::enumToScalar(TestBackedEnum::Green));
        $this->assertSame('blue', EncryptedRow::enumToScalar(TestBackedEnum::Blue));
    }

    /**
     * @dataProvider engineProvider
     * @throws Exception
     */
    #[DataProvider("engineProvider")]
    public function testEncryptedRowWithEnums(CipherSweet $engine): void
    {
        $eR = new EncryptedRow($engine, 'foo');
        $eR->addTextField('color');
        $eR->addTextField('status');
        $eR->addBlindIndex('status', new BlinDIndex('status_idx', [], 64, true));
        $eR->addBlindIndex('color', new BlinDIndex('color_idx', [], 64, true));

        $encrypted = $eR->encryptRow([
            'color' => TestBackedEnum::Blue,
            'status' => TestUnitEnum::Open,
        ]);
        $this->assertArrayHasKey('color', $encrypted);
        $this->assertArrayHasKey('status', $encrypted);
        $this->assertIsString($encrypted['color']);
        $this->assertIsString($encrypted['status']);
        // Verify not plaintext:
        $this->assertNotSame('blue', $encrypted['color']);
        $this->assertNotSame('Open', $encrypted['status']);
        $decrypted = $eR->decryptRow($encrypted);

        // Now let's verify we decrypted successfully
        $this->assertSame('blue', $decrypted['color']);
        $this->assertSame('Open', $decrypted['status']);

        $indexes = $eR->getAllBlindIndexes([
            'color' => TestBackedEnum::Blue,
            'status' => TestUnitEnum::Open,
        ]);
        $this->assertArrayHasKey('color_idx', $indexes);
        $this->assertArrayHasKey('status_idx', $indexes);
        $this->assertNotSame('blue', $indexes['color_idx']);
        $this->assertNotSame('Open', $indexes['status_idx']);

        $indexes2 = $eR->getAllBlindIndexes([
            'color' => 'blue',
            'status' => 'Open',
        ]);
        $this->assertSame($indexes2['color_idx'], $indexes['color_idx']);
        $this->assertSame($indexes2['status_idx'], $indexes['status_idx']);
    }
}

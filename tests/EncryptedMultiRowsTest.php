<?php
namespace ParagonIE\CipherSweet\Tests;

use Exception;
use ParagonIE\CipherSweet\AAD;
use ParagonIE\CipherSweet\BlindIndex;
use ParagonIE\CipherSweet\CipherSweet;
use ParagonIE\CipherSweet\EncryptedField;
use ParagonIE\CipherSweet\EncryptedMultiRows;
use ParagonIE\CipherSweet\EncryptedRow;
use ParagonIE\CipherSweet\Exception\ArrayKeyException;
use ParagonIE\CipherSweet\Exception\CipherSweetException;
use ParagonIE\CipherSweet\Exception\CryptoOperationException;
use ParagonIE\CipherSweet\Exception\InvalidCiphertextException;
use ParagonIE\CipherSweet\Exception\JsonMapException;
use ParagonIE\CipherSweet\JsonFieldMap;
use ParagonIE\CipherSweet\Transformation\Lowercase;
use PHPUnit\Framework\Attributes\BeforeClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Random\RandomException;
use SodiumException;

/**
 * Class EncryptedMultiRowsTest
 * @package ParagonIE\CipherSweet\Tests
 */
class EncryptedMultiRowsTest extends TestCase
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
     * @var CipherSweet $boringEngine
     */
    protected CipherSweet $boringEngine;

    /**
     * @var CipherSweet $fipsRandom
     */
    protected CipherSweet $fipsRandom;

    /**
     * @var CipherSweet $naclRandom
     */
    protected CipherSweet $naclRandom;

    /**
     * @var CipherSweet $boringRandom
     */
    protected CipherSweet $boringRandom;

    /**
     * @throws ArrayKeyException
     * @throws CipherSweetException
     * @throws CryptoOperationException
     * @throws InvalidCiphertextException
     * @throws RandomException
     * @throws SodiumException
     */
    public function testConstructorDefaults(): void
    {
        $engine = $this->createBoringEngine();
        $multi = new EncryptedMultiRows($engine);
        $this->assertSame($engine, $multi->getEngine());
        $this->assertSame($engine->getBackend(), $multi->getBackend());
        $this->assertTrue($multi->getFlatIndexes());
        $this->assertFalse($multi->getTypedIndexes());
        $this->assertSame([], $multi->listTables());

        // Default context binding permits interoperability with a standalone row.
        $multi->addTextField('records', 'secret');
        $row = $multi->getEncryptedRowObjectForTable('records');
        $this->assertFalse($row->getTypedIndexes());
        $this->assertTrue($row->getFlatIndexes());
        $this->assertSame(['records'], $multi->listTables());
        $plain = ['secret' => 'value'];
        $standalone = (new EncryptedRow($engine, 'records'))
            ->addTextField('secret');
        $this->assertSame($plain, $standalone->decryptRow($row->encryptRow($plain)));
    }

    /**
     * @throws CipherSweetException
     * @throws CryptoOperationException
     * @throws RandomException
     */
    public function testExplicitContextBindingAndDefaultReset(): void
    {
        $multi = new EncryptedMultiRows($this->createBoringEngine(), true, true);
        $this->assertTrue($multi->getTypedIndexes());
        $this->assertFalse($multi->getFlatIndexes());
        $multi->addTextField('records', 'secret');
        $row = $multi->getEncryptedRowObjectForTable('records');
        $this->assertTrue($row->getTypedIndexes());
        $this->assertSame(['table=records;field=secret'], $row->getAADSource('secret')->getLiterals());
        $this->assertSame($multi, $multi->setAutoBindContext());
        $multi->addTextField('records', 'unbound', 'id');
        $this->assertSame([], $row->getAADSource('unbound')->getLiterals());
        $this->assertSame(['id'], $row->getAADSource('unbound')->getFieldNames());
    }

    /**
     * @throws CipherSweetException
     * @throws CryptoOperationException
     * @throws RandomException
     * @throws Exception
     */
    public function testCompoundIndexFactoryDefaults(): void
    {
        $multi = new EncryptedMultiRows($this->createBoringEngine());
        $slow = $multi->createCompoundIndex('records', 'slow');
        $fast = $multi->createFastCompoundIndex('records', 'fast');
        $row = $multi->getEncryptedRowObjectForTable('records');
        $this->assertSame(['slow' => $slow, 'fast' => $fast], $row->getCompoundIndexObjects());
        foreach ([$slow, $fast] as $index) {
            $this->assertSame([], $index->getColumns());
            $this->assertSame(256, $index->getFilterBitLength());
            $this->assertSame([], $index->getHashConfig());
        }
        $this->assertSame('slow', $slow->getName());
        $this->assertFalse($slow->getFastHash());
        $this->assertSame('fast', $fast->getName());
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
        $multi = new EncryptedMultiRows($this->createBoringEngine());
        $slow = $multi->createCompoundIndex(
            'records',
            'configured',
            ['first', 'last'],
            128,
            false,
            ['opslimit' => 5]
        );
        $fast = $multi->createFastCompoundIndex(
            'records',
            'fast',
            ['first', 'last'],
            128,
            ['opslimit' => 5]
        );
        foreach ([$slow, $fast] as $index) {
            $this->assertSame(['first', 'last'], $index->getColumns());
            $this->assertSame(128, $index->getFilterBitLength());
            $this->assertSame(['opslimit' => 5], $index->getHashConfig());
        }
        $this->assertFalse($slow->getFastHash());
        $this->assertTrue($fast->getFastHash());
        $this->assertSame(
            ['configured' => $slow, 'fast' => $fast],
            $multi->getEncryptedRowObjectForTable('records')->getCompoundIndexObjects()
        );
    }

    /**
     * @beforeClass
     * @before
     * @throws Exception
     */
    #[BeforeClass]
    public function before(): void
    {
        $this->fipsEngine = $this->createFipsEngine('4e1c44f87b4cdf21808762970b356891db180a9dd9850e7baf2a79ff3ab8a2fc');
        $this->naclEngine = $this->createModernEngine('4e1c44f87b4cdf21808762970b356891db180a9dd9850e7baf2a79ff3ab8a2fc');
        $this->boringEngine = $this->createBoringEngine('4e1c44f87b4cdf21808762970b356891db180a9dd9850e7baf2a79ff3ab8a2fc');

        $this->fipsRandom = $this->createFipsEngine();
        $this->naclRandom = $this->createModernEngine();
        $this->boringRandom = $this->createBoringEngine();
    }

    /**
     * @throws Exception
     */
    public function testFlatInherits(): void
    {
        if (empty($this->fipsEngine)) {
            $this->before();
        }
        $engines = [$this->fipsEngine, $this->fipsRandom, $this->naclEngine, $this->naclRandom];
        foreach ($engines as $engine) {
            $mr = (new EncryptedMultiRows($engine, true))
                ->addTable('foo')
                ->addTable('bar');

            foreach ($mr->listTables() as $table) {
                $this->assertSame(
                    $mr->getTypedIndexes(),
                    $mr->getEncryptedRowObjectForTable($table)->getTypedIndexes()
                );
            }
        }
    }

    /**
     * @throws Exception
     */
    public function testEncryptedMultiRowsSetup(): void
    {
        if (empty($this->fipsEngine)) {
            $this->before();
        }
        $engines = [$this->fipsEngine, $this->fipsRandom, $this->naclEngine, $this->naclRandom];
        foreach ($engines as $engine) {
            $mr = (new EncryptedMultiRows($engine))
                ->addTable('foo')
                ->addTable('bar');
            $this->assertSame(['foo', 'bar'], $mr->listTables(), 'Tables test 1');

            $mr->addTextField('foo', 'column1');
            $mr->addBooleanField('foo', 'column2');
            $this->assertSame(['foo', 'bar'], $mr->listTables(), 'Tables test 2');

            $mr->addIntegerField('baz', 'column1');
            $this->assertSame(['foo', 'bar', 'baz'], $mr->listTables(), 'Tables test 3');

            $eR = $mr->getEncryptedRowObjectForTable('foo');
            $this->assertSame(['column1', 'column2'], $eR->listEncryptedFields(), 'Encrypted fields test 1');

            $eR = $mr->getEncryptedRowObjectForTable('bar');
            $this->assertSame([], $eR->listEncryptedFields(), 'Encrypted fields test 2');

            $eR = $mr->getEncryptedRowObjectForTable('baz');
            $this->assertSame(['column1'], $eR->listEncryptedFields(), 'Encrypted fields test 2');
        }
    }

    /**
     * @param ?CipherSweet $engine
     * @return EncryptedMultiRows
     * @throws CipherSweetException
     * @throws JsonMapException
     * @throws Exception
     */
    public function getMultiRows(?CipherSweet $engine = null): EncryptedMultiRows
    {
        if (empty($this->fipsEngine)) {
            $this->before();
        }
        if (empty($engine)) {
            $engine = $this->fipsEngine;
        }
        $mr = (new EncryptedMultiRows($engine))
            ->addTable('foo')
            ->addTable('bar');
        $mr->addIntegerField('foo', 'column1')
            ->addTextField('foo', 'column2')
            ->addBooleanField('foo', 'column3');
        $mr->addIntegerField('bar', 'column1');
        $mr->addIntegerField('baz', 'column1');

        $map = (new JsonFieldMap())
            ->addTextField('qux')
            ->addIntegerField('quux');

        $mr->addJsonField('foo', 'column4', $map);

        $mr->addBlindIndex(
            'foo',
            'column2',
            (new BlindIndex('foo_column2_idx', [new Lowercase()], 32, true))
        );
        return $mr;
    }

    /**
     * @throws ArrayKeyException
     * @throws CryptoOperationException
     * @throws CipherSweetException
     * @throws SodiumException
     * @throws Exception
     */
    public function testUsage(): void
    {
        $mr = $this->getMultiRows();
        $rows = $this->getDummyPlaintext();

        $mr->setTypedIndexes(true);
        list($outRow, $indexes) = $mr->prepareForStorage($rows);
        $again = $mr->getBlindIndexesForTable('foo', $rows['foo']);
        $this->assertSame($again, $indexes['foo']);
        $decrypted = $mr->decryptManyRows($outRow);
        $this->assertIsNotArray($outRow['foo']['column4'], 'column4 not encrypted');
        $this->assertNotSame($outRow, $decrypted, 'prepareForStorage() encryption');
        $this->assertSame($rows, $decrypted, 'prepareForStorage() decryption');
        $this->assertEquals($indexes, [
            'foo' => [
                'foo_column2_idx' => [
                    'type' => 'vxb6t3nzfqqv2',
                    'value' => '65b71d96'
                ]
            ],
            'bar' => [],
            'baz' => []
        ], 'prepareForStorage() indices');

        $decrypt2 = $mr->decryptManyRows($outRow);
        $this->assertSame($decrypted, $decrypt2, 'Both decryption APIs must produce the same output');

        $indexes2 = $mr->getAllBlindIndexes($rows);
        $this->assertSame($indexes, $indexes2, 'Both blind index APIs must produce the same output');

        // Additional authenticated data (sourced from ID column)
        $mr2 = $this->getMultiRows()
            ->setAadSourceField('foo', 'column1', 'id');
        $outRow2 = $mr2->encryptManyRows($rows);
        $decrypted2 = $mr2->decryptManyRows($outRow2);

        $this->assertSame($rows, $decrypted2, 'Decryption must be the same');
        try {
            $mr->decryptManyRows($outRow2);
            $this->fail('AAD stripping was permitted');
        } catch (Exception $ex) {
            $this->assertInstanceOf(InvalidCiphertextException::class, $ex);
        }
        try {
            $mr2->decryptManyRows($outRow);
            $this->fail('AAD stripping was permitted');
        } catch (Exception $ex) {
            $this->assertInstanceOf(InvalidCiphertextException::class, $ex);
        }
    }

    private function getDummyPlaintext(): array
    {
        return [
            'foo' => [
                'id' => 123456,
                'column1' => 654321,
                'column2' => 'paragonie',
                'column3' => true,
                'column4' => ['qux' => 'paragon', 'quux' => 1234],
                'extra' => 'test'
            ],
            'bar' => [
                'id' => 554353,
                'foo_id' => 123456,
                'column1' => 654321
            ],
            'baz' => [
                'id' => 3174521,
                'foo_id' => 123456,
                'column1' => 654322
            ]
        ];
    }

    /**
     * @dataProvider engineProvider
     *
     * @throws ArrayKeyException
     * @throws CryptoOperationException
     * @throws CipherSweetException
     * @throws SodiumException
     * @throws Exception
     */
    #[DataProvider("engineProvider")]
    public function testXAllEngines(?CipherSweet $engine = null): void
    {
        $mr = $this->getMultiRows($engine);
        $rows = $this->getDummyPlaintext();

        $mr->setTypedIndexes(true);
        list($outRow, $indexes) = $mr->prepareForStorage($rows);
        $decrypted = $mr->decryptManyRows($outRow);
        $this->assertIsNotArray($outRow['foo']['column4'], 'column4 not encrypted');
        $this->assertNotSame($outRow, $decrypted, 'prepareForStorage() encryption');
        $this->assertSame($rows, $decrypted, 'prepareForStorage() decryption');

        $decrypt2 = $mr->decryptManyRows($outRow);
        $this->assertSame($decrypted, $decrypt2, 'Both decryption APIs must produce the same output');

        $indexes2 = $mr->getAllBlindIndexes($rows);
        $this->assertSame($indexes, $indexes2, 'Both blind index APIs must produce the same output');

        // Additional authenticated data (sourced from ID column)
        $mr2 = $this->getMultiRows()
            ->setAadSourceField('foo', 'column1', 'id');
        $outRow2 = $mr2->encryptManyRows($rows);
        $decrypted2 = $mr2->decryptManyRows($outRow2);

        $this->assertSame($rows, $decrypted2, 'Decryption must be the same');
        try {
            $mr->decryptManyRows($outRow2);
            $this->fail('AAD stripping was permitted');
        } catch (Exception $ex) {
            $this->assertInstanceOf(InvalidCiphertextException::class, $ex);
        }
        try {
            $mr2->decryptManyRows($outRow);
            $this->fail('AAD stripping was permitted');
        } catch (Exception $ex) {
            $this->assertInstanceOf(InvalidCiphertextException::class, $ex);
        }
    }

    /**
     * @throws CryptoOperationException
     * @throws RandomException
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
    public function testFieldsAreNotSwappable(CipherSweet $engine): void
    {
        $eR = new EncryptedMultiRows($engine);
        $eR
            ->addOptionalTextField('foo', 'field1')
            ->addOptionalTextField('foo', 'field2');

        $plain = ['foo' => ['field1' => 'example', 'field2' => 'message']];
        $encrypted = $eR->encryptManyRows($plain);
        $swapped = [];
        [$swapped['foo']['field1'], $swapped['foo']['field2']] = [$encrypted['foo']['field2'], $encrypted['foo']['field1']];
        // Sanity check: Did we actually swap them?
        $this->assertSame($swapped['foo']['field2'], $encrypted['foo']['field1']);
        $this->assertSame($swapped['foo']['field1'], $encrypted['foo']['field2']);

        // Is decryption successful still?
        $decrypted = $eR->decryptManyRows($encrypted);
        $this->assertSame($plain['foo']['field1'], $decrypted['foo']['field1']);
        $this->assertSame($plain['foo']['field2'], $decrypted['foo']['field2']);

        // Okay, let's decryptRow() on the swapped values. This must throw.
        try {
            $eR->decryptManyRows($swapped);
            $this->fail('Expected decryptRow() to fail.');
        } catch (CipherSweetException|SodiumException) {
        }
    }

    /**
     * @dataProvider engineProvider
     * @throws Exception
     */
    #[DataProvider("engineProvider")]
    public function testOptionalFields(CipherSweet $engine): void
    {
        $eR = new EncryptedMultiRows($engine);
        $eR
            ->addOptionalBooleanField('foo', 'bar')
            ->addOptionalFloatField('foo', 'baz')
            ->addOptionalIntegerField('foo', 'qux')
            ->addOptionalTextField('foo', 'quux');

        $null = ['foo' => ['bar' => null, 'baz' => null, 'qux' => null, 'quux' => null]];
        $encrypted = $eR->encryptManyRows($null);
        $this->assertSame($null, $encrypted);

        // Boolean fields treat NULl as a value. Optional booleans do not.
        $eR->addBooleanField('foo', 'testing');
        $null['foo']['testing'] = null;
        $encrypted = $eR->encryptManyRows($null);
        $this->assertNotSame($null, $encrypted);
    }

    /**
     * @throws Exception
     */
    public function testAutomaticBindingIsIndependentOfRegistrationOrder(): void
    {
        $engine = self::createBoringEngine();
        $early = (new EncryptedMultiRows($engine, autoBindContext: true))
            ->setPrimaryKeyColumnName('records', 'id')
            ->addTextField('records', 'secret', 'tenant_id');
        $late = (new EncryptedMultiRows($engine))
            ->addTextField('records', 'secret')
            ->setAutoBindContext(true)
            ->setPrimaryKeyColumnName('records', 'id')
            ->setAadSourceField('records', 'secret', 'tenant_id');
        $row = $late->getEncryptedRowObjectForTable('records');
        $source = $row->getAADSource('secret');
        $this->assertSame(['table=records;field=secret'], $source->getLiterals());
        $this->assertSame(['tenant_id', 'id'], $source->getFieldNames());

        $plain = ['records' => ['id' => 0, 'tenant_id' => 10, 'secret' => 'message']];
        [$encrypted] = $late->prepareForStorage($plain);
        $this->assertSame($plain, $early->decryptManyRows($encrypted));
        $this->assertSame($plain, $late->decryptManyRows($early->encryptManyRows($plain)));

        // Match the original encoding of a fully configured field, including the table and column.
        $field = new EncryptedField($engine, 'records', 'secret');
        $aad = new AAD(['id', 'tenant_id'], ['table=records;field=secret']);
        $this->assertSame(
            'message',
            $field->decryptValue($encrypted['records']['secret'], $aad->canonicalize($plain['records']))
        );

        $encrypted['records']['id'] = 1;
        $this->expectException(SodiumException::class);
        $late->decryptManyRows($encrypted);
    }

    /**
     * @throws Exception
     */
    public function testResetPreservesExplicitAAD(): void
    {
        $rows = (new EncryptedMultiRows(self::createBoringEngine(), autoBindContext: true))
            ->addTextField('records', 'secret', 'tenant_id')
            ->setPrimaryKeyColumnName('records', 'id');
        $row = $rows->getEncryptedRowObjectForTable('records');
        $this->assertSame(['tenant_id', 'id'], $row->getAADSource('secret')->getFieldNames());

        $rows->setAutoBindContext(false)->setPrimaryKeyColumnName('records', null);
        $this->assertEquals(AAD::field('tenant_id'), $row->getAADSource('secret'));
    }

    /**
     * @throws Exception
     */
    public function testLateAutomaticBindingAppliesToJsonAndExistingSources(): void
    {
        $map = (new JsonFieldMap())->addTextField(['token']);
        $rows = (new EncryptedMultiRows(self::createBoringEngine()))
            ->addOptionalJsonField('records', 'payload', $map, new AAD(['tenant_id'], ['v1']))
            ->setPrimaryKeyColumnName('records', 'id')
            ->setAutoBindContext(true);
        $row = $rows->getEncryptedRowObjectForTable('records');
        $this->assertSame(['v1', 'table=records;field=payload'], $row->getAADSource('payload')->getLiterals());
        $plain = ['id' => 1, 'tenant_id' => 'a', 'payload' => ['token' => 'message']];
        $encrypted = $row->encryptRow($plain);
        $this->assertSame($plain, $row->decryptRow($encrypted));

        $encrypted['id'] = 2;
        $this->expectException(InvalidCiphertextException::class);
        $row->decryptRow($encrypted);
    }

    /**
     * @dataProvider engineProvider
     * @throws Exception
     */
    #[DataProvider("engineProvider")]
    public function testAutoBind(CipherSweet $engine): void
    {
        $eR = (new EncryptedMultiRows($engine))
            ->setAutoBindContext(true)
            ->setPrimaryKeyColumnName('users', 'user_id')
            ->addTextField('users', 'first_name', 'tenant_id')
            ->addTextField('users', 'last_name', 'tenant_id')
            ->addOptionalIntegerField('users', 'salary')
            ->addFloatField('payments', 'amount')
            ->addOptionalJsonField('payments', 'metadata', (new JsonFieldMap()));

        $eR->createCompoundIndex(
            'users',
            'users_full_name',
            ['first_name', 'last_name'],
            16
        );
        $eR->createFastCompoundIndex(
            'users',
            'users_full_name_salary',
            ['first_name', 'last_name', 'salary'],
            16
        );

        $encrypted = $eR->encryptManyRows(['users' => [
            'user_id' => 12345,
            'tenant_id' => 'local_library_34120',
            'first_name' => 'Samuel',
            'last_name' => 'Clemens',
            'salary' => 55000
        ]]);
        $table = $eR->getEncryptedRowObjectForTable('users');

        $decrypted = $eR->decryptManyRows($encrypted);
        $this->assertSame($decrypted['users']['first_name'], 'Samuel');
        $this->assertSame($decrypted['users']['salary'], 55000);

        // Verify we cannot swap them and still decrypt
        try {
            $badColumns = $encrypted;
            [
                $badColumns['users']['last_name'],
                $badColumns['users']['first_name']
            ] = [
                $encrypted['users']['first_name'],
                $encrypted['users']['last_name']
            ];
            $eR->decryptManyRows($badColumns);
            $this->fail('Confused deputy attack is possible');
        } catch (InvalidCiphertextException|SodiumException) {
        }

        // Drop the primary key
        try {
            $eR->encryptManyRows(['users' => [
                // 'user_id' => 12345,
                'tenant_id' => 'local_library_34120',
                'first_name' => 'Samuel',
                'last_name' => 'Clemens',
                'salary' => 55000
            ]]);
            $this->fail('Primary key binding requires primary key to be defined');
        } catch (CipherSweetException) {
        }

        // Drop the AAD column: tenant_id
        try {
            $badColumns = $encrypted;
            unset($badColumns['users']['tenant_id']);
            $eR->decryptManyRows($badColumns);
            $this->fail('AAD column is necessary to decrypt');
        } catch (CipherSweetException|SodiumException) {
        }

        // Alter the AAD column: tenant_id
        try {
            $badColumns = $encrypted;
            $badColumns['users']['tenant_id'] = 'wromg value lol';
            $eR->decryptManyRows($badColumns);
            $this->fail('Incorrect AAD column accepted');
        } catch (CipherSweetException|SodiumException) {
        }
    }
}

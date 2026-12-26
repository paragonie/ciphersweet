<?php
namespace ParagonIE\CipherSweet\Tests;

use Exception;
use ParagonIE\CipherSweet\AAD;
use ParagonIE\CipherSweet\EncryptedFile;
use ParagonIE\CipherSweet\Exception\CipherSweetException;
use ParagonIE\CipherSweet\Exception\CryptoOperationException;
use ParagonIE\CipherSweet\Exception\InvalidAADException;
use ParagonIE\ConstantTime\Binary;
use ParagonIE\ConstantTime\Hex;
use PHPUnit\Framework\Attributes\BeforeClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Random\RandomException;

/**
 * Class EncryptedFileTest
 * @package ParagonIE\CipherSweet\Tests
 */
class EncryptedFileTest extends TestCase
{
    use CreatesEngines;

    private ?string $tempFile = null;

    /** @var EncryptedFile $brng */
    private $brng;

    /** @var EncryptedFile $fips */
    private $fips;

    /** @var EncryptedFile $nacl */
    private $nacl;

    /**
     * @before
     * @throws CryptoOperationException
     */
    #[BeforeClass]
    public function before(): void
    {
        $this->fips = new EncryptedFile(
            self::createFipsEngine('4e1c44f87b4cdf21808762970b356891db180a9dd9850e7baf2a79ff3ab8a2fc')
        );

        $this->nacl = new EncryptedFile(
            self::createModernEngine('4e1c44f87b4cdf21808762970b356891db180a9dd9850e7baf2a79ff3ab8a2fc')
        );

        $this->brng = new EncryptedFile(
            self::createBoringEngine('4e1c44f87b4cdf21808762970b356891db180a9dd9850e7baf2a79ff3ab8a2fc')
        );
    }

    protected function tearDown(): void
    {
        if ($this->tempFile !== null) {
            unlink($this->tempFile);
        }
    }

    /**
     * @throws Exception
     */
    public function testFipsEncryptStream()
    {
        if (empty($this->fips)) {
            $this->before();
        }
        $message = "Paragon Initiative Enterprises\n" . \random_bytes(256);

        $input = $this->fips->getStreamForFile('php://temp');
        \fwrite($input, $message);
        $this->assertFalse($this->fips->isStreamEncrypted($input));

        $output = $this->fips->getStreamForFile('php://temp');
        $this->fips->encryptStream($input, $output);
        $this->assertTrue($this->fips->isStreamEncrypted($output));

        \fseek($output, 0, SEEK_SET);
        $header = \fread($output, 5);
        \fseek($output, 0, SEEK_SET);

        $this->assertSame(
            $this->fips->getBackendPrefix(),
            $header,
            'Encrypted stream does not have the correct header'
        );

        $decrypted = $this->fips->getStreamForFile('php://temp');
        $this->fips->decryptStream($output, $decrypted);
        $this->assertFalse($this->fips->isStreamEncrypted($decrypted));

        \fseek($input, 0, SEEK_SET);
        \fseek($decrypted, 0, SEEK_SET);

        $this->assertSame(
            Hex::encode(\stream_get_contents($input)),
            Hex::encode(\stream_get_contents($decrypted))
        );
    }

    /**
     * @throws Exception
     */
    public function testFipsPasswordEncryptStream()
    {
        if (empty($this->fips)) {
            $this->before();
        }
        $message = "Paragon Initiative Enterprises\n" . \random_bytes(256);
        $password = 'correct horse battery staple';

        $input = $this->fips->getStreamForFile('php://temp');
        \fwrite($input, $message);
        $this->assertFalse($this->fips->isStreamEncrypted($input));

        $output = $this->fips->getStreamForFile('php://temp');
        $this->fips->encryptStreamWithPassword($input, $output, $password);
        $this->assertTrue($this->fips->isStreamEncrypted($output));

        \fseek($output, 0, SEEK_SET);
        $header = \fread($output, 5);
        \fseek($output, 0, SEEK_SET);

        $this->assertSame(
            $this->fips->getBackendPrefix(),
            $header,
            'Encrypted stream does not have the correct header'
        );

        $decrypted = $this->fips->getStreamForFile('php://temp');
        $this->fips->decryptStreamWithPassword($output, $decrypted, $password);
        $this->assertFalse($this->fips->isStreamEncrypted($decrypted));

        \fseek($input, 0, SEEK_SET);
        \fseek($decrypted, 0, SEEK_SET);

        $this->assertSame(
            Hex::encode(\stream_get_contents($input)),
            Hex::encode(\stream_get_contents($decrypted))
        );
    }

    /**
     * @throws Exception
     */
    public function testModernEncryptStream()
    {
        if (empty($this->nacl)) {
            $this->before();
        }
        $message = "Paragon Initiative Enterprises\n" . \random_bytes(256);

        $input = $this->nacl->getStreamForFile('php://temp');
        \fwrite($input, $message);
        $this->assertFalse($this->nacl->isStreamEncrypted($input));

        $output = $this->nacl->getStreamForFile('php://temp');
        $this->nacl->encryptStream($input, $output);
        $this->assertTrue($this->nacl->isStreamEncrypted($output));

        \fseek($output, 0, SEEK_SET);
        $header = \fread($output, 5);
        \fseek($output, 0, SEEK_SET);

        $this->assertSame(
            $this->nacl->getBackendPrefix(),
            $header,
            'Encrypted stream does not have the correct header'
        );

        $decrypted = $this->nacl->getStreamForFile('php://temp');
        $this->nacl->decryptStream($output, $decrypted);
        $this->assertFalse($this->nacl->isStreamEncrypted($decrypted));

        \fseek($input, 0, SEEK_SET);
        \fseek($decrypted, 0, SEEK_SET);

        $this->assertSame(
            Hex::encode(\stream_get_contents($input)),
            Hex::encode(\stream_get_contents($decrypted))
        );
    }

    /**
     * @throws Exception
     */
    public function testModernPasswordEncryptStream(): void
    {
        if (empty($this->nacl)) {
            $this->before();
        }
        if (!\ParagonIE_Sodium_Compat::crypto_pwhash_is_available()) {
            // We cannot
            $this->markTestSkipped('Cannot test this without libsodium');
        }
        $message = "Paragon Initiative Enterprises\n" . \random_bytes(256);
        $password = 'correct horse battery staple';

        $input = $this->nacl->getStreamForFile('php://temp');
        \fwrite($input, $message);
        $this->assertFalse($this->nacl->isStreamEncrypted($input));

        $output = $this->nacl->getStreamForFile('php://temp');
        $this->nacl->encryptStreamWithPassword($input, $output, $password);
        $this->assertTrue($this->nacl->isStreamEncrypted($output));

        \fseek($output, 0, SEEK_SET);
        $header = \fread($output, 5);
        \fseek($output, 0, SEEK_SET);

        $this->assertSame(
            $this->nacl->getBackendPrefix(),
            $header,
            'Encrypted stream does not have the correct header'
        );

        $decrypted = $this->nacl->getStreamForFile('php://temp');
        $this->nacl->decryptStreamWithPassword($output, $decrypted, $password);
        $this->assertFalse($this->nacl->isStreamEncrypted($decrypted));

        \fseek($input, 0, SEEK_SET);
        \fseek($decrypted, 0, SEEK_SET);

        $this->assertSame(
            Hex::encode(\stream_get_contents($input)),
            Hex::encode(\stream_get_contents($decrypted))
        );
    }

    /**
     * @throws Exception
     */
    public function testBoringEncryptStream()
    {
        if (empty($this->brng)) {
            $this->before();
        }
        $message = "Paragon Initiative Enterprises\n" . \random_bytes(256);

        $input = $this->brng->getStreamForFile('php://temp');
        \fwrite($input, $message);
        $this->assertFalse($this->brng->isStreamEncrypted($input));

        $output = $this->brng->getStreamForFile('php://temp');
        $this->brng->encryptStream($input, $output);
        $this->assertTrue($this->brng->isStreamEncrypted($output));

        \fseek($output, 0, SEEK_SET);
        $header = \fread($output, 5);
        \fseek($output, 0, SEEK_SET);

        $this->assertSame(
            $this->brng->getBackendPrefix(),
            $header,
            'Encrypted stream does not have the correct header'
        );

        $decrypted = $this->brng->getStreamForFile('php://temp');
        $this->brng->decryptStream($output, $decrypted);
        $this->assertFalse($this->brng->isStreamEncrypted($decrypted));

        \fseek($input, 0, SEEK_SET);
        \fseek($decrypted, 0, SEEK_SET);

        $this->assertSame(
            Hex::encode(\stream_get_contents($input)),
            Hex::encode(\stream_get_contents($decrypted))
        );
    }

    /**
     * @throws Exception
     */
    public function testBoringPasswordEncryptStream()
    {
        if (empty($this->brng)) {
            $this->before();
        }
        if (!\ParagonIE_Sodium_Compat::crypto_pwhash_is_available()) {
            // We cannot
            $this->markTestSkipped('Cannot test this without libsodium');
            return;
        }
        $message = "Paragon Initiative Enterprises\n" . \random_bytes(256);
        $password = 'correct horse battery staple';

        $input = $this->brng->getStreamForFile('php://temp');
        \fwrite($input, $message);
        $this->assertFalse($this->brng->isStreamEncrypted($input));

        $output = $this->brng->getStreamForFile('php://temp');
        $this->brng->encryptStreamWithPassword($input, $output, $password);
        $this->assertTrue($this->brng->isStreamEncrypted($output));

        \fseek($output, 0, SEEK_SET);
        $header = \fread($output, 5);
        \fseek($output, 0, SEEK_SET);

        $this->assertSame(
            $this->brng->getBackendPrefix(),
            $header,
            'Encrypted stream does not have the correct header'
        );

        $decrypted = $this->brng->getStreamForFile('php://temp');
        $this->brng->decryptStreamWithPassword($output, $decrypted, $password);
        $this->assertFalse($this->brng->isStreamEncrypted($decrypted));

        \fseek($input, 0, SEEK_SET);
        \fseek($decrypted, 0, SEEK_SET);

        $this->assertSame(
            Hex::encode(\stream_get_contents($input)),
            Hex::encode(\stream_get_contents($decrypted))
        );
    }

    /**
     * @throws CryptoOperationException
     * @throws RandomException
     */
    public static function encryptedFileProvider(): array
    {

        $fips = new EncryptedFile(
            self::createFipsEngine('4e1c44f87b4cdf21808762970b356891db180a9dd9850e7baf2a79ff3ab8a2fc')
        );

        $nacl = new EncryptedFile(
            self::createModernEngine('4e1c44f87b4cdf21808762970b356891db180a9dd9850e7baf2a79ff3ab8a2fc')
        );

        $brng = new EncryptedFile(
            self::createBoringEngine('4e1c44f87b4cdf21808762970b356891db180a9dd9850e7baf2a79ff3ab8a2fc')
        );
        return [
            [$brng],
            [$fips],
            [$nacl],
        ];
    }

    /**
     * @dataProvider encryptedFileProvider
     * @throws Exception
     */
    #[DataProvider("encryptedFileProvider")]
    public function testEncryptedFileWithAAD(EncryptedFile $encFile): void
    {
        $message = "Paragon Initiative Enterprises\n" . \random_bytes(256);

        $input = $encFile->getStreamForFile('php://temp');
        \fwrite($input, $message);
        $this->assertFalse($encFile->isStreamEncrypted($input));
        $aad = AAD::literal('unit testing');

        $output = $encFile->getStreamForFile('php://temp');
        $encFile->encryptStream($input, $output, $aad);
        $this->assertTrue($encFile->isStreamEncrypted($output));

        $dummy1 = $encFile->getStreamForFile('php://temp');
        $encFile->decryptStream($output, $dummy1, $aad);
        $contents = stream_get_contents($dummy1);
        $this->assertSame($message, $contents, 'Sanity check on encryption');

        try {
            $dummy2 = $encFile->getStreamForFile('php://temp');
            $encFile->decryptStream($output, $dummy2);
            $this->fail('Decryption with wrong AAD should fail!');
        } catch (CipherSweetException|\SodiumException) {
        }
    }

    /**
     * @throws Exception
     */
    #[DataProvider('encryptedFileProvider')]
    public function testStreamsRejectUnresolvedAAD(EncryptedFile $file): void
    {
        $input = $file->getStreamForFile();
        $output = $file->getStreamForFile();
        fwrite($input, 'message');
        $aad = new AAD(['tenant_id']);
        try {
            $file->encryptStream($input, $output, $aad);
            $this->fail('Encryption accepted an AAD column without a row');
        } catch (InvalidAADException) {
            $this->assertSame(0, fstat($output)['size']);
        }

        $file->encryptStream($input, $output);
        $this->expectException(InvalidAADException::class);
        $file->decryptStream($output, $file->getStreamForFile(), $aad);
    }

    /**
     * @throws Exception
     */
    public function testInvalidAADLeavesFileIntact(): void
    {
        $file = new EncryptedFile(self::createBoringEngine());
        $path = $this->tempFile = tempnam(sys_get_temp_dir(), 'ciphersweet');
        file_put_contents($path, 'message');

        $this->expectException(InvalidAADException::class);
        try {
            $file->encryptFile($path, $path, AAD::field('tenant_id'));
        } finally {
            $this->assertSame('message', file_get_contents($path));
        }
    }

    /**
     * @throws Exception
     */
    public function testEncryptedSameFile()
    {
        if (empty($this->fips)) {
            $this->before();
        }
        $path = $this->tempFile = tempnam(sys_get_temp_dir(), 'ciphersweet');
        $message = "Paragon Initiative Enterprises\n" . \random_bytes(256);
        \file_put_contents($path, $message);

        $this->fips->encryptFile($path, $path);
        $contents = \file_get_contents($path);
        $this->assertSame(
            Binary::safeSubstr($contents, 0, 5),
            $this->fips->getBackendPrefix()
        );
        $this->fips->decryptFile($path, $path);
        $this->assertSame($message, \file_get_contents($path));

        $this->nacl->encryptFile($path, $path);
        $contents = \file_get_contents($path);
        $this->assertSame(
            Binary::safeSubstr($contents, 0, 5),
            $this->nacl->getBackendPrefix()
        );
        $this->nacl->decryptFile($path, $path);
        $this->assertSame($message, \file_get_contents($path));

        $this->brng->encryptFile($path, $path);
        $contents = \file_get_contents($path);
        $this->assertSame(
            Binary::safeSubstr($contents, 0, 5),
            $this->brng->getBackendPrefix()
        );
        $this->brng->decryptFile($path, $path);
        $this->assertSame($message, \file_get_contents($path));

        $password = 'correct horse battery staple';

        $this->fips->encryptFileWithPassword($path, $path, $password);
        $this->fips->decryptFileWithPassword($path, $path, $password);
        $this->assertSame($message, \file_get_contents($path));

        if (\ParagonIE_Sodium_Compat::crypto_pwhash_is_available()) {
            $this->nacl->encryptFileWithPassword($path, $path, $password);
            $this->nacl->decryptFileWithPassword($path, $path, $password);
            $this->assertSame($message, \file_get_contents($path));
        }
    }
}

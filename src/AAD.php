<?php
declare(strict_types=1);
namespace ParagonIE\CipherSweet;

use ParagonIE\CipherSweet\Exception\InvalidAADException;
use ParagonIE\ConstantTime\Binary;
use SensitiveParameter;

/**
 * Defines an interface for combining multiple plaintext fields into the AAD
 * for a given field.
 */
class AAD
{
    public function __construct(
        protected array $fieldNames = [],
        protected array $literals = [],
        protected bool $legacy = false
    ) {}

    public function addFieldName(string $fieldName): self
    {
        if (!in_array($fieldName, $this->fieldNames, true)) {
            $this->fieldNames [] = $fieldName;
        }
        return $this;
    }

    public function addLiteral(string $literal): self
    {
        if (!in_array($literal, $this->literals, true)) {
            $this->literals [] = $literal;
        }
        return $this;
    }

    /**
     * Returns a canonicalized string representing these AAD inputs
     *
     * @param array $plaintextRow
     * @return string
     * @throws InvalidAADException if a referenced column is missing or empty
     */
    public function canonicalize(#[SensitiveParameter] array $plaintextRow = []): string
    {
        $count = count($this->fieldNames) + count($this->literals);
        if ($this->legacy && $count <= 1) {
            if ($this->fieldNames !== []) {
                return self::fieldValue($plaintextRow, array_values($this->fieldNames)[0]);
            }
            return (string) (array_values($this->literals)[0] ?? '');
        }

        // We assume field names and literal AAD values are not sensitive
        // and can therefore be sorted without worry of side-channel leaks
        sort($this->fieldNames);
        sort($this->literals);

        // First 8 bytes: number of pieces total
        $encoded = self::le64($count);

        // Next 8 bytes: number of fields
        $count = count($this->fieldNames);
        $encoded .= self::le64($count);

        // Next 8 bytes: number of literals
        $count = count($this->literals);
        $encoded .= self::le64($count);

        // Now let's encode each field
        // |name| + name + |value| + value
        foreach ($this->fieldNames as $fieldName) {
            $encoded .= self::le64(Binary::safeStrlen($fieldName));
            $encoded .= $fieldName;

            $fieldValue = self::fieldValue($plaintextRow, $fieldName);
            $encoded .= self::le64(Binary::safeStrlen($fieldValue));
            $encoded .= $fieldValue;
        }

        // Now encode each literal value
        // |value| + value
        foreach ($this->literals as $literal) {
            $literalValue = (string) $literal;
            $encoded .= self::le64(Binary::safeStrlen($literalValue));
            $encoded .= $literalValue;
        }

        // We should now have a canonical string representing this AAD
        return $encoded;
    }

    /**
     * Return a new AAD object with all field values collapsed to literals.
     *
     * @param array $row
     * @return self
     * @throws InvalidAADException
     */
    public function getCollapsed(#[SensitiveParameter] array $row): self
    {
        $clone = new AAD([], $this->literals);
        sort($this->fieldNames);
        foreach ($this->fieldNames as $fieldName) {
            $clone->addLiteral(self::fieldValue($row, $fieldName));
        }
        sort($clone->literals);
        return $clone;
    }

    public function getFieldNames(): array
    {
        return $this->fieldNames;
    }

    public function getLegacy(): bool
    {
        return $this->legacy;
    }

    public function getLiterals(): array
    {
        return $this->literals;
    }

    /**
     * Append multiple AADs to the same field
     *
     * @param AAD $other
     * @return $this
     */
    public function merge(AAD $other): self
    {
        $self = clone $this;
        foreach ($other->fieldNames as $fieldName) {
            if (!in_array($fieldName, $self->fieldNames, true)) {
                $self->fieldNames []= $fieldName;
            }
        }
        foreach ($other->literals as $literal) {
            if (!in_array($literal, $self->literals, true)) {
                $self->literals []= $literal;
            }
        }
        // We aren't using legacy mode for this:
        $self->legacy = false;
        return $self;
    }

    /**
     * Enforce for a field name. Enforces legacy behavior.
     *
     * @param string|AAD $input
     * @return self
     */
    public static function field(string|AAD $input): self
    {
        if ($input instanceof AAD) {
            return clone $input;
        } elseif ($input === '') {
            return new AAD([], [], true);
        }
        return new AAD([$input], [], true);
    }

    /**
     * Initialize for a string literal. Enforces legacy behavior.
     *
     * @param string|AAD $input
     * @return self
     */
    public static function literal(string|AAD $input): self
    {
        if ($input instanceof AAD) {
            return clone $input;
        } elseif ($input === '') {
            return new AAD([], [], true);
        }
        return new AAD([], [$input], true);
    }

    /**
     * @throws InvalidAADException
     */
    private static function fieldValue(
        #[SensitiveParameter] array $row,
        string $fieldName
    ): string {
        if (!array_key_exists($fieldName, $row)) {
            throw new InvalidAADException('Missing AAD source column: ' . $fieldName);
        }
        $value = $row[$fieldName];
        if (!is_scalar($value) || (string) $value === '') {
            throw new InvalidAADException('Expected a non-empty scalar for AAD source column: ' . $fieldName);
        }
        return (string) $value;
    }

    private static function le64(int $length): string
    {
        return pack('P', $length);
    }
}

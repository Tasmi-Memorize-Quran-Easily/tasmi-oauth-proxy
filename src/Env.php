<?php

declare(strict_types=1);

namespace Tasmi\Auth;

final class Env
{
    private array $values;

    private function __construct(array $values)
    {
        $this->values = $values;
    }

    public static function load(string $path): self
    {
        if (!is_file($path)) {
            return new self([]);
        }

        $parsed = @parse_ini_file($path, false, INI_SCANNER_RAW);
        if ($parsed === false) {
            throw new \RuntimeException('Failed to parse .env file at ' . $path);
        }

        return new self($parsed);
    }

    public function require(string $key): string
    {
        $value = $this->values[$key] ?? getenv($key);

        if ($value === false || $value === null || $value === '') {
            throw new \RuntimeException('Missing required environment variable: ' . $key);
        }

        return (string) $value;
    }
}

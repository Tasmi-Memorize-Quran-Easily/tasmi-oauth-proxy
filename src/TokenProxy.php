<?php

declare(strict_types=1);

namespace Tasmi\Auth;

final class TokenProxy
{
    private string $clientId;
    private string $clientSecret;
    private string $tokenUrl;

    public function __construct(string $clientId, string $clientSecret, string $tokenUrl)
    {
        $this->clientId = $clientId;
        $this->clientSecret = $clientSecret;
        $this->tokenUrl = $tokenUrl;
    }

    public function exchange(array $body): void
    {
        $missing = $this->missingStringFields($body, ['code', 'code_verifier', 'redirect_uri']);
        if ($missing !== null) {
            $this->respondValidationError($missing);
            return;
        }

        $this->forward([
            'grant_type'    => 'authorization_code',
            'code'          => $body['code'],
            'code_verifier' => $body['code_verifier'],
            'redirect_uri'  => $body['redirect_uri'],
            'client_id'     => $this->clientId,
            'client_secret' => $this->clientSecret,
        ]);
    }

    public function refresh(array $body): void
    {
        $missing = $this->missingStringFields($body, ['refresh_token']);
        if ($missing !== null) {
            $this->respondValidationError($missing);
            return;
        }

        $this->forward([
            'grant_type'    => 'refresh_token',
            'refresh_token' => $body['refresh_token'],
            'client_id'     => $this->clientId,
            'client_secret' => $this->clientSecret,
        ]);
    }

    private function missingStringFields(array $body, array $required): ?string
    {
        foreach ($required as $field) {
            if (!array_key_exists($field, $body) || !is_string($body[$field]) || $body[$field] === '') {
                return $field;
            }
        }
        return null;
    }

    private function forward(array $formFields): void
    {
        $ch = curl_init($this->tokenUrl);
        if ($ch === false) {
            $this->respondJson(500, ['error' => 'server_error', 'error_description' => 'failed to initialize upstream request']);
            return;
        }

        curl_setopt_array($ch, [
            CURLOPT_POST           => true,
            CURLOPT_POSTFIELDS     => http_build_query($formFields, '', '&', PHP_QUERY_RFC3986),
            CURLOPT_HTTPHEADER     => [
                'Content-Type: application/x-www-form-urlencoded',
                'Accept: application/json',
            ],
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT        => 15,
            CURLOPT_CONNECTTIMEOUT => 5,
            CURLOPT_FOLLOWLOCATION => false,
        ]);

        $responseBody = curl_exec($ch);
        $status       = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $curlErrno    = curl_errno($ch);
        curl_close($ch);

        if ($responseBody === false || $curlErrno !== 0 || $status === 0) {
            $this->respondJson(502, ['error' => 'upstream_unreachable', 'error_description' => 'failed to reach token endpoint']);
            return;
        }

        http_response_code($status);
        header('Content-Type: application/json');
        echo $responseBody;
    }

    private function respondValidationError(string $field): void
    {
        $this->respondJson(400, [
            'error'             => 'invalid_request',
            'error_description' => 'missing or invalid field: ' . $field,
        ]);
    }

    private function respondJson(int $status, array $payload): void
    {
        http_response_code($status);
        header('Content-Type: application/json');
        echo json_encode($payload, JSON_UNESCAPED_SLASHES);
    }
}

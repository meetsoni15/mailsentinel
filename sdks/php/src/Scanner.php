<?php

declare(strict_types=1);

namespace MailSentinel;

use FFI;

final class Scanner
{
    private FFI $ffi;
    private int $handle = 0;

    private const CDEF = '
        void* ms_version(void);
        void ms_free_string(void* s);
        uint64_t ms_scanner_new(const char* config_json);
        void ms_scanner_free(uint64_t handle);
        void* ms_check_email(uint64_t handle, const char* email);
        void* ms_analyze_email(uint64_t handle, const char* email);
        void* ms_check_domain(uint64_t handle, const char* domain);
        void* ms_analyze_domain(uint64_t handle, const char* domain);
        void* ms_check_ip(uint64_t handle, const char* ip);
        void* ms_check_spf(uint64_t handle, const char* domain);
        void* ms_check_dkim(uint64_t handle, const char* domain, const char* selector);
        void* ms_check_dmarc(uint64_t handle, const char* domain);
        void* ms_check_mx(uint64_t handle, const char* domain);
        void* ms_check_reputation(uint64_t handle, const char* target);
    ';

    /** @param array<string, mixed> $config */
    public function __construct(array $config = [], ?string $libPath = null)
    {
        $resolved = self::findLibrary($libPath);
        $this->ffi = FFI::cdef(self::CDEF, $resolved);
        $cfgJson = json_encode($config ?: new \stdClass(), JSON_THROW_ON_ERROR);
        $this->handle = (int) $this->ffi->ms_scanner_new($cfgJson);
        if ($this->handle === 0) {
            throw new MailSentinelException('INIT_FAILED', 'failed to initialize MailSentinel scanner');
        }
    }

    public function __destruct()
    {
        $this->close();
    }

    public function close(): void
    {
        if ($this->handle !== 0) {
            $this->ffi->ms_scanner_free($this->handle);
            $this->handle = 0;
        }
    }

    public static function findLibrary(?string $explicitPath = null): string
    {
        if ($explicitPath !== null && $explicitPath !== '') {
            return $explicitPath;
        }
        $env = getenv('MAILSENTINEL_LIB_PATH');
        if ($env !== false && $env !== '') {
            return $env;
        }
        $fname = match (PHP_OS_FAMILY) {
            'Darwin' => 'libmailsentinel.dylib',
            'Windows' => 'mailsentinel.dll',
            default => 'libmailsentinel.so',
        };
        $osTag = match (PHP_OS_FAMILY) {
            'Darwin' => 'darwin',
            'Windows' => 'windows',
            default => 'linux',
        };
        $machine = strtolower(php_uname('m'));
        $archTag = (str_contains($machine, 'arm64') || str_contains($machine, 'aarch64')) ? 'arm64' : 'amd64';
        $candidates = [
            dirname(__DIR__) . "/native/{$osTag}-{$archTag}/{$fname}",
            dirname(__DIR__) . "/native/{$fname}",
            dirname(__DIR__, 3) . "/bin/{$fname}",
            "/usr/local/lib/{$fname}",
            "/usr/lib/{$fname}",
        ];
        foreach ($candidates as $c) {
            if (is_file($c)) {
                return $c;
            }
        }
        return $fname;
    }

    public function version(): string
    {
        return $this->takeString($this->ffi->ms_version());
    }

    /** @return array<string, mixed> */
    public function checkEmail(string $email): array { return $this->unwrap($this->ffi->ms_check_email($this->handle, $email)); }
    /** @return array<string, mixed> */
    public function analyzeEmail(string $email): array { return $this->unwrap($this->ffi->ms_analyze_email($this->handle, $email)); }
    /** @return array<string, mixed> */
    public function checkDomain(string $domain): array { return $this->unwrap($this->ffi->ms_check_domain($this->handle, $domain)); }
    /** @return array<string, mixed> */
    public function analyzeDomain(string $domain): array { return $this->unwrap($this->ffi->ms_analyze_domain($this->handle, $domain)); }
    /** @return array<string, mixed> */
    public function checkIP(string $ip): array { return $this->unwrap($this->ffi->ms_check_ip($this->handle, $ip)); }
    /** @return array<string, mixed> */
    public function checkSPF(string $domain): array { return $this->unwrap($this->ffi->ms_check_spf($this->handle, $domain)); }
    /** @return array<string, mixed> */
    public function checkDKIM(string $domain, string $selector): array { return $this->unwrap($this->ffi->ms_check_dkim($this->handle, $domain, $selector)); }
    /** @return array<string, mixed> */
    public function checkDMARC(string $domain): array { return $this->unwrap($this->ffi->ms_check_dmarc($this->handle, $domain)); }
    /** @return array<string, mixed> */
    public function checkMX(string $domain): array { return $this->unwrap($this->ffi->ms_check_mx($this->handle, $domain)); }
    /** @return array<string, mixed> */
    public function checkReputation(string $target): array { return $this->unwrap($this->ffi->ms_check_reputation($this->handle, $target)); }

    private function takeString(?FFI\CData $ptr): string
    {
        if ($ptr === null) {
            return '';
        }
        try {
            return FFI::string($ptr);
        } finally {
            $this->ffi->ms_free_string($ptr);
        }
    }

    /** @return array<string, mixed> */
    private function unwrap(?FFI\CData $ptr): array
    {
        $raw = $this->takeString($ptr);
        /** @var array<string, mixed> $env */
        $env = json_decode($raw, true, 512, JSON_THROW_ON_ERROR);
        if (empty($env['ok'])) {
            $err = $env['error'] ?? [];
            throw new MailSentinelException(
                (string) ($err['code'] ?? 'UNKNOWN_ERROR'),
                (string) ($err['message'] ?? 'check failed')
            );
        }
        return (array) ($env['data'] ?? []);
    }
}

<?php
namespace App;

class Signatures
{
    // PHP 7.3-compatible: remove typed properties
    private $dangerousFunctions = [];
    private $suspiciousRegex = [];
    private $webshellKeywords = [];
    private $weights = [
        'dangerousFunction' => 1,
        'suspiciousRegex' => 3,
        'webshellKeyword' => 5,
        'archiveBulk' => 2,
    ];

    public static function fromFile(string $jsonFile): self
    {
        $sig = new self();
        if (is_file($jsonFile)) {
            $data = json_decode((string)file_get_contents($jsonFile), true) ?: [];
            $sig->dangerousFunctions = array_values(array_unique(array_map('strval', $data['dangerousFunctions'] ?? [])));
            $sig->suspiciousRegex = array_values(array_unique(array_map('strval', $data['suspiciousRegex'] ?? [])));
            $sig->webshellKeywords = array_values(array_unique(array_map('strval', $data['webshellKeywords'] ?? [])));
            if (!empty($data['weights']) && is_array($data['weights'])) {
                $sig->weights = array_merge($sig->weights, $data['weights']);
            }
        }
        return $sig;
    }

    /** Analyze content and return [score:int, matches: array] */
    public function analyze(string $content): array
    {
        $score = 0;
        $matches = [];

        // Quick skip for empty
        if ($content === '') {
            return [$score, $matches];
        }

        // Dangerous functions (simple substring search)
        $lower = strtolower($content);
        foreach ($this->dangerousFunctions as $fn) {
            if (strpos($lower, strtolower($fn) . '(') !== false) {
                $score += $this->weights['dangerousFunction'];
                $matches[] = [
                    'type' => 'dangerousFunction',
                    'pattern' => $fn,
                ];
            }
        }

        // Suspicious regex patterns
        foreach ($this->suspiciousRegex as $pattern) {
            set_error_handler(function(){}); // silence bad regex
            $ok = @preg_match($pattern, $content);
            restore_error_handler();
            if ($ok === 1) {
                $score += $this->weights['suspiciousRegex'];
                $matches[] = [
                    'type' => 'suspiciousRegex',
                    'pattern' => $pattern,
                ];
            }
        }

        // Webshell keywords
        foreach ($this->webshellKeywords as $kw) {
            if (stripos($content, $kw) !== false) {
                $score += $this->weights['webshellKeyword'];
                $matches[] = [
                    'type' => 'webshellKeyword',
                    'pattern' => $kw,
                ];
            }
        }

        return [$score, $matches];
    }

    public function getWeight(string $key): int
    {
        return (int)($this->weights[$key] ?? 0);
    }
}

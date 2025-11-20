<?php
namespace App;

class Reporter
{
    public function writeJson(array $results, string $outFile): void
    {
        @mkdir(dirname($outFile), 0755, true);
        file_put_contents($outFile, json_encode($results, JSON_PRETTY_PRINT));
    }

    public static function summarize(array $results): array
    {
        $summary = [
            'scanned' => 0,
            'flagged' => 0,
            'quarantined' => 0,
        ];
        foreach ($results as $r) {
            $summary['scanned']++;
            if (!empty($r['flagged'])) $summary['flagged']++;
            if (!empty($r['quarantineId'])) $summary['quarantined']++;
        }
        return $summary;
    }
}

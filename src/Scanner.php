<?php
namespace App;

use App\Util\FileIterator;
use App\Util\ArchiveInspector;

class Scanner
{
    // PHP 7.3-compatible: remove typed properties
    private $signatures; // Signatures
    private $options;    // array
    private $quarantine; // Quarantine|null

    public function __construct(Signatures $signatures, array $options = [], ?Quarantine $quarantine = null)
    {
        $this->signatures = $signatures;
        $this->options = $options + [
            'extensions' => ['php'],
            'exclude' => [],
            'max_file_size_bytes' => 2 * 1024 * 1024,
            'threshold' => 5,
            'delete' => false,
            'quarantine' => false,
            'archive_entry_threshold' => 200,
        ];
        $this->quarantine = $quarantine;
    }

    /**
     * Scan a path and return array of results per file
     * Each result: [path, relative, size, score, matches[], flagged(bool), quarantineId?]
     */
    public function scan(string $path): array
    {
        $results = [];
        foreach (FileIterator::iterate($path, $this->options['extensions'], $this->options['exclude'], (int)$this->options['max_file_size_bytes']) as [$full, $rel, $size]) {
            $content = @file_get_contents($full);
            if ($content === false) continue;
            [$score, $matches] = $this->signatures->analyze($content);

            // Optional: if archive, count entries and add to score/matches
            $ext = strtolower(pathinfo($full, PATHINFO_EXTENSION));
            if (in_array($ext, ['zip','tar','tgz','gz','phar'], true)) {
                $entries = ArchiveInspector::countEntries($full);
                if ($entries !== null) {
                    $entry['archiveEntries'] = $entries;
                    if ($entries >= (int)$this->options['archive_entry_threshold']) {
                        $score += $this->signatures->getWeight('archiveBulk');
                        $matches[] = [
                            'type' => 'archiveBulk',
                            'pattern' => 'entries>=' . $this->options['archive_entry_threshold'],
                            'value' => $entries,
                        ];
                    }
                }
            }
            $flagged = ($score >= (int)$this->options['threshold']);
            $entry = [
                'path' => $full,
                'relative' => $rel,
                'size' => $size,
                'score' => $score,
                'matches' => $matches,
                'flagged' => $flagged,
            ];
            if ($flagged) {
                if (!empty($this->options['delete'])) {
                    @unlink($full);
                    $entry['deleted'] = true;
                } elseif (!empty($this->options['quarantine']) && $this->quarantine) {
                    $qid = $this->quarantine->move($full);
                    if ($qid) $entry['quarantineId'] = $qid;
                }
            }
            $results[] = $entry;
        }
        return $results;
    }
}

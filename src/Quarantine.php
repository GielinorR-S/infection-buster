<?php
namespace App;

class Quarantine
{
    // PHP 7.3-compatible: remove typed property
    private $quarantineDir; // string

    public function __construct(string $quarantineDir)
    {
        $this->quarantineDir = rtrim($quarantineDir, DIRECTORY_SEPARATOR);
        if (!is_dir($this->quarantineDir)) {
            @mkdir($this->quarantineDir, 0755, true);
        }
    }

    /** Move file to quarantine and return an ID (sha1 of original path + mtime). */
    public function move(string $fullPath): string
    {
        if (!is_file($fullPath)) return '';
        $id = sha1($fullPath . '|' . @filemtime($fullPath));
        $target = $this->quarantineDir . DIRECTORY_SEPARATOR . $id . '.qf';
        $meta = [
            'original' => $fullPath,
            'mtime' => @filemtime($fullPath),
            'size' => @filesize($fullPath),
            'time' => time(),
        ];
        if (@rename($fullPath, $target)) {
            file_put_contents($this->quarantineDir . DIRECTORY_SEPARATOR . $id . '.json', json_encode($meta, JSON_PRETTY_PRINT));
            return $id;
        }
        return '';
    }

    /** Restore quarantined file by ID. Returns true on success. */
    public function restore(string $id): bool
    {
        $metaFile = $this->quarantineDir . DIRECTORY_SEPARATOR . $id . '.json';
        $data = is_file($metaFile) ? json_decode((string)file_get_contents($metaFile), true) : null;
        if (!$data || empty($data['original'])) return false;
        $src = $this->quarantineDir . DIRECTORY_SEPARATOR . $id . '.qf';
        $dst = $data['original'];
        @mkdir(dirname($dst), 0755, true);
        return @rename($src, $dst);
    }
}

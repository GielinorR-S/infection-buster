<?php
namespace App\Util;

class ArchiveInspector
{
    /**
     * Returns number of entries inside an archive (zip/tar/tgz/phar) if supported, or null if unsupported.
     */
    public static function countEntries(string $path): ?int
    {
        $ext = strtolower(pathinfo($path, PATHINFO_EXTENSION));
        if ($ext === 'zip') {
            if (class_exists('ZipArchive')) {
                $zip = new \ZipArchive();
                if ($zip->open($path) === true) {
                    $count = $zip->numFiles;
                    $zip->close();
                    return (int)$count;
                }
            }
            return null;
        }
        if (in_array($ext, ['tar','tgz','gz'], true)) {
            // Attempt via PharData for tar/tgz
            try {
                if ($ext === 'gz' || $ext === 'tgz') {
                    // Try to read gzipped tar
                    $phar = new \PharData($path);
                } else {
                    $phar = new \PharData($path);
                }
                $count = 0;
                foreach (new \RecursiveIteratorIterator($phar) as $file) {
                    $count++;
                }
                return $count;
            } catch (\Throwable $e) {
                return null;
            }
        }
        if ($ext === 'phar') {
            try {
                $phar = new \Phar($path);
                $count = 0;
                foreach (new \RecursiveIteratorIterator($phar) as $file) {
                    $count++;
                }
                return $count;
            } catch (\Throwable $e) {
                return null;
            }
        }
        return null;
    }
}

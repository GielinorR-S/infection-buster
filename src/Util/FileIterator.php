<?php
namespace App\Util;

class FileIterator
{
    /**
     * Iterate files under $basePath filtered by $extensions and excluding any path segments in $excludeDirs
     * Yields [fullPath, relativePath, size]
     */
    public static function iterate(string $basePath, array $extensions, array $excludeDirs, int $maxFileSizeBytes): \Generator
    {
        $basePath = rtrim($basePath, DIRECTORY_SEPARATOR);
        if (!is_dir($basePath)) {
            return; // nothing
        }
        // Normalize extensions and build matcher
        $lowerExts = array_map('strtolower', $extensions);
        $matchAll = in_array('*', $lowerExts, true) || in_array('all', $lowerExts, true);
        $extPattern = '/\.(' . implode('|', array_map(function($e){ return preg_quote(ltrim(strtolower($e), '.'), '/'); }, $extensions)) . ')$/i';
        // Exclusion set by directory base name match
        $excludeSet = array_flip($excludeDirs);
        // Iterator with safe flags (skip unreadable children)
        $rdiFlags = \FilesystemIterator::SKIP_DOTS | \FilesystemIterator::FOLLOW_SYMLINKS;
        $rdiFlags |= defined('RecursiveDirectoryIterator::CATCH_GET_CHILD') ? (int)constant('RecursiveDirectoryIterator::CATCH_GET_CHILD') : 0;

        $iter = new \RecursiveIteratorIterator(
            new \RecursiveCallbackFilterIterator(
                new \RecursiveDirectoryIterator($basePath, $rdiFlags),
                function ($current, $key, $iterator) use ($excludeSet) {
                    try {
                        $name = $current->getFilename();
                        if ($current->isDir() && isset($excludeSet[$name])) {
                            return false;
                        }
                    } catch (\UnexpectedValueException $e) {
                        // Permission denied or unreadable directory; skip
                        return false;
                    }
                    return true;
                }
            ),
            \RecursiveIteratorIterator::LEAVES_ONLY
        );

        $baseLen = strlen($basePath) + 1;
        foreach ($iter as $fileInfo) {
            /** @var \SplFileInfo $fileInfo */
            if (!$fileInfo->isFile()) continue;
            $path = $fileInfo->getPathname();
            if (!$matchAll && !preg_match($extPattern, $path)) continue;
            $size = (int) $fileInfo->getSize();
            if ($maxFileSizeBytes > 0 && $size > $maxFileSizeBytes) continue;
            $rel = substr($path, $baseLen);
            yield [$path, $rel, $size];
        }
    }
}

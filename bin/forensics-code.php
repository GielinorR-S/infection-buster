#!/usr/bin/env php
<?php
$root = realpath(__DIR__ . '/..');

function println($s=''){ fwrite(STDOUT, $s . PHP_EOL); }

$long = [
    'path::',
    'report::',
    'extensions::',
    'exclude::',
    'max-bytes::',
];
$opt = getopt('', $long);

$path = $opt['path'] ?? dirname($root);
$report = $opt['report'] ?? ($root . '/storage/reports/forensics-code-' . date('Ymd-His') . '.json');
$extensions = isset($opt['extensions']) ? array_filter(array_map('trim', explode(',', $opt['extensions']))) : ['php','phtml','phps','inc'];
$exclude = isset($opt['exclude']) ? array_filter(array_map('trim', explode(',', $opt['exclude']))) : ['vendor','node_modules','storage','.git','.idea','.vscode'];
$maxBytes = isset($opt['max-bytes']) ? max(0,(int)$opt['max-bytes']) : 1024*1024; // 1MB default

println('Forensics-code scanning writers and network calls in: ' . $path);

$excludeSet = array_flip($exclude);
$extPattern = '/\.(' . implode('|', array_map(function($e){ return preg_quote(ltrim($e, '.'), '/'); }, $extensions)) . ')$/i';

$patterns = [
    'write:file_put_contents' => '/\\bfile_put_contents\\s*\\(/i',
    'write:fopen_wax' => '/\\bfopen\\s*\\(\\s*[\"\"][^\"\"]+[\"\"]\\s*,\\s*[\"\"][wax][\"\"]/i',
    'write:fwrite' => '/\\bfwrite\\s*\\(/i',
    'write:move_uploaded_file' => '/\\bmove_uploaded_file\\s*\\(/i',
    'write:copy' => '/\\bcopy\\s*\\(/i',
    'write:rename' => '/\\brename\\s*\\(/i',
    'exec:system' => '/\\bsystem\\s*\\(/i',
    'exec:shell_exec' => '/\\bshell_exec\\s*\\(/i',
    'exec:exec' => '/\\bexec\\s*\\(/i',
    'exec:passthru' => '/\\bpassthru\\s*\\(/i',
    'exec:proc_open' => '/\\bproc_open\\s*\\(/i',
    'net:curl' => '/\\bcurl_(init|setopt|exec)\\b/i',
    'net:http_fgc' => '/\\bfile_get_contents\\s*\\(\\s*[\"\"](http|https):\\/\\/[^\"\"]+[\"\"]/i',
    'obf:eval_base64' => '/\\beval\\s*\\(\\s*base64_decode\\s*\\(/i',
    'obf:gzinflate_base64' => '/gzinflate\\s*\\(\\s*base64_decode\\s*\\(/i',
];

$iter = new RecursiveIteratorIterator(
    new RecursiveCallbackFilterIterator(
        new RecursiveDirectoryIterator($path, FilesystemIterator::SKIP_DOTS | FilesystemIterator::FOLLOW_SYMLINKS),
        function ($current) use ($excludeSet) {
            $name = $current->getFilename();
            if ($current->isDir() && isset($excludeSet[$name])) return false;
            return true;
        }
    ),
    RecursiveIteratorIterator::LEAVES_ONLY
);

$results = [];
foreach ($iter as $info) {
    /** @var SplFileInfo $info */
    if (!$info->isFile()) continue;
    $pathName = $info->getPathname();
    if (!preg_match($extPattern, $pathName)) continue;
    $size = (int)$info->getSize();
    $data = @file_get_contents($pathName, false, null, 0, $maxBytes > 0 ? $maxBytes : $size);
    if ($data === false) continue;
    $hits = [];
    foreach ($patterns as $label=>$rx) {
        set_error_handler(function(){});
        $count = @preg_match_all($rx, $data, $m);
        restore_error_handler();
        if ($count && $count > 0) {
            $hits[$label] = $count;
        }
    }
    if (!empty($hits)) {
        $results[] = [
            'path' => $pathName,
            'size' => $size,
            'mtime' => (int)$info->getMTime(),
            'hits' => $hits,
        ];
    }
}

// Sort by total hits desc
usort($results, function($a,$b){
    $sa = array_sum($a['hits']);
    $sb = array_sum($b['hits']);
    if ($sa === $sb) return strcmp($a['path'], $b['path']);
    return $sb <=> $sa;
});

$out = [
    'path' => $path,
    'extensions' => $extensions,
    'exclude' => $exclude,
    'max_bytes' => $maxBytes,
    'found' => count($results),
    'results' => $results,
];

@mkdir(dirname($report), 0755, true);
file_put_contents($report, json_encode($out, JSON_PRETTY_PRINT));
println('Writer/network forensics report: ' . $report . ' (matches: ' . count($results) . ')');

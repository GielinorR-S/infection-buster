#!/usr/bin/env php
<?php
$root = realpath(__DIR__ . '/..');
$autoload = $root . '/vendor/autoload.php';
if (is_file($autoload)) {
    require $autoload;
} else {
    spl_autoload_register(function ($class) use ($root) {
        if (strpos($class, 'App\\') === 0) {
            $rel = str_replace('App\\', '', $class);
            $rel = str_replace('\\', DIRECTORY_SEPARATOR, $rel);
            $file = $root . '/src/' . $rel . '.php';
            if (is_file($file)) require $file;
        }
    });
}

use App\Util\FileIterator;

function println($m=''){ fwrite(STDOUT, $m . PHP_EOL); }

$long = [
    'path::',
    'init',
    'diff',
    'update',
    'index::',
    'report::',
    'extensions::',
    'exclude::',
    'hash-max-bytes::',
];
$opt = getopt('', $long);

$path = $opt['path'] ?? dirname($root);
$indexFile = $opt['index'] ?? ($root . '/storage/reports/tracker-index.json');
$reportFile = $opt['report'] ?? ($root . '/storage/reports/tracker-report-' . date('Ymd-His') . '.json');
$extensions = isset($opt['extensions']) ? array_filter(array_map('trim', explode(',', $opt['extensions']))) : ['*'];
$exclude = isset($opt['exclude']) ? array_filter(array_map('trim', explode(',', $opt['exclude']))) : ['vendor','node_modules','storage','.git','.idea','.vscode'];
$hashMax = isset($opt['hash-max-bytes']) ? max(0,(int)$opt['hash-max-bytes']) : 2 * 1024 * 1024; // 2MB default

$doInit = array_key_exists('init', $opt);
$doDiff = array_key_exists('diff', $opt);
$doUpdate = array_key_exists('update', $opt);

if (!$doInit && !$doDiff && !$doUpdate) {
    println('Usage: php bin/tracker.php --init|--diff|--update [--path=DIR] [--index=FILE] [--report=FILE] [--extensions=*] [--exclude=vendor,...] [--hash-max-bytes=2097152]');
    exit(1);
}

function build_index(string $path, array $extensions, array $exclude, int $hashMax): array {
    $index = [];
    foreach (FileIterator::iterate($path, $extensions, $exclude, 0) as [$full, $rel, $size]) {
        $entry = [
            'size' => (int)$size,
            'mtime' => (int)@filemtime($full),
        ];
        if ($hashMax === 0 || $size <= $hashMax) {
            $h = @hash_file('sha1', $full);
            if ($h !== false) $entry['sha1'] = $h;
        }
        $index[$rel] = $entry;
    }
    ksort($index);
    return $index;
}

function load_index(string $file): array {
    if (!is_file($file)) return [];
    $data = json_decode((string)file_get_contents($file), true);
    return is_array($data) ? $data : [];
}

if ($doInit) {
    println('Tracker: building baseline index for ' . $path);
    $idx = build_index($path, $extensions, $exclude, $hashMax);
    @mkdir(dirname($indexFile), 0755, true);
    file_put_contents($indexFile, json_encode($idx, JSON_PRETTY_PRINT));
    println('Baseline written: ' . $indexFile . ' (' . count($idx) . ' files)');
}

if ($doDiff) {
    println('Tracker: diff current state against baseline: ' . $indexFile);
    $old = load_index($indexFile);
    $cur = build_index($path, $extensions, $exclude, $hashMax);

    $added = array_diff_key($cur, $old);
    $deleted = array_diff_key($old, $cur);
    $changed = [];

    foreach ($cur as $rel => $ent) {
        if (!isset($old[$rel])) continue;
        $prev = $old[$rel];
        $shaNew = $ent['sha1'] ?? '';
        $shaOld = $prev['sha1'] ?? '';
        $diffSha = ($shaNew && $shaOld && $shaNew !== $shaOld);
        $diffMeta = ($ent['size'] ?? 0) !== ($prev['size'] ?? 0) || ($ent['mtime'] ?? 0) !== ($prev['mtime'] ?? 0);
        if ($diffSha || $diffMeta) {
            $changed[$rel] = [
                'old' => $prev,
                'new' => $ent,
                'changed_by' => [
                    'sha1' => $diffSha,
                    'size' => ($ent['size'] ?? 0) !== ($prev['size'] ?? 0),
                    'mtime' => ($ent['mtime'] ?? 0) !== ($prev['mtime'] ?? 0),
                ]
            ];
        }
    }

    $out = [
        'path' => $path,
        'extensions' => $extensions,
        'exclude' => $exclude,
        'stats' => [
            'baseline_files' => count($old),
            'current_files' => count($cur),
            'added' => count($added),
            'deleted' => count($deleted),
            'changed' => count($changed),
        ],
        'added' => array_keys($added),
        'deleted' => array_keys($deleted),
        'changed' => $changed,
    ];

    @mkdir(dirname($reportFile), 0755, true);
    file_put_contents($reportFile, json_encode($out, JSON_PRETTY_PRINT));
    println('Diff report written: ' . $reportFile);
}

if ($doUpdate) {
    println('Tracker: updating baseline to current state');
    $idx = build_index($path, $extensions, $exclude, $hashMax);
    @mkdir(dirname($indexFile), 0755, true);
    file_put_contents($indexFile, json_encode($idx, JSON_PRETTY_PRINT));
    println('Baseline updated: ' . $indexFile . ' (' . count($idx) . ' files)');
}

#!/usr/bin/env php
<?php
$root = realpath(__DIR__ . '/..');
$autoload = $root . '/vendor/autoload.php';
if (is_file($autoload)) require $autoload;

spl_autoload_register(function ($class) use ($root) {
    if (strpos($class, 'App\\') === 0) {
        $rel = str_replace('App\\', '', $class);
        $rel = str_replace('\\', DIRECTORY_SEPARATOR, $rel);
        $file = $root . '/src/' . $rel . '.php';
        if (is_file($file)) require $file;
    }
});

use App\Util\FileIterator;
use App\Quarantine;
use App\Signatures;
use App\Scanner;
use App\Reporter;

function println($s=''){ fwrite(STDOUT, $s . PHP_EOL); }

$long = [
    'path::',
    'mode::', // uploads-new, signatures
    'since-hours::',
    'report::',
    'quarantine-dir::',
    'threshold::',
    'extensions::',
    'exclude::',
];
$opt = getopt('', $long);

$path = $opt['path'] ?? dirname($root);
$mode = $opt['mode'] ?? 'uploads-new';
$since = isset($opt['since-hours']) ? max(0,(int)$opt['since-hours']) : 24;
$reportFile = $opt['report'] ?? ($root . '/storage/reports/guard-' . $mode . '-' . date('Ymd-His') . '.json');
$quarantineDir = $opt['quarantine-dir'] ?? ($root . '/storage/quarantine');
$threshold = isset($opt['threshold']) ? (int)$opt['threshold'] : 5;
$extensions = isset($opt['extensions']) ? array_filter(array_map('trim', explode(',', $opt['extensions']))) : ['php','phtml','php5','php7'];
$exclude = isset($opt['exclude']) ? array_filter(array_map('trim', explode(',', $opt['exclude']))) : ['vendor','node_modules','storage','.git','.idea','.vscode'];

println("Guard mode: $mode | path: $path | since: $since h");
@mkdir(dirname($reportFile), 0755, true);

$out = [
    'mode' => $mode,
    'path' => $path,
    'since_hours' => $since,
    'quarantined' => [],
    'scanned' => 0,
];

$cutoff = time() - ($since * 3600);
$q = new Quarantine($quarantineDir);

if ($mode === 'uploads-new') {
    $targets = [];
    foreach (FileIterator::iterate($path, $extensions, $exclude, 0) as [$full,$rel,$size]) {
        if (@filemtime($full) < $cutoff) continue;
        if (preg_match('/(^|\\/)(uploads?|images?|media|wp-content\\/uploads)(\\/|$)/i', $rel)) {
            $targets[] = [$full,$rel,$size];
        }
    }
    $out['scanned'] = count($targets);
    foreach ($targets as [$full,$rel,$size]) {
        $id = $q->move($full);
        if ($id) $out['quarantined'][] = ['path'=>$rel,'id'=>$id];
    }
    file_put_contents($reportFile, json_encode($out, JSON_PRETTY_PRINT));
    println('Quarantined: ' . count($out['quarantined']) . ' new PHP files in uploads-like dirs.');
    println('Report: ' . $reportFile);
    exit(0);
}

if ($mode === 'signatures') {
    $cfg = require $root . '/config/config.php';
    $sigFile = $cfg['PATHS']['SIGNATURES_FILE'] ?? ($root . '/signatures/patterns.json');
    $signatures = Signatures::fromFile($sigFile);
    $scanner = new Scanner($signatures, [
        'extensions' => $extensions,
        'exclude' => $exclude,
        'max_file_size_bytes' => (int)($cfg['SCAN_DEFAULTS']['max_file_size_bytes'] ?? 2 * 1024 * 1024),
        'threshold' => $threshold,
        'quarantine' => true,
    ], new Quarantine($quarantineDir));

    $results = $scanner->scan($path);
    foreach ($results as $r) {
        if (!empty($r['quarantineId'])) {
            $out['quarantined'][] = ['path'=>$r['relative'],'id'=>$r['quarantineId'],'score'=>$r['score']];
        }
    }
    $out['scanned'] = count($results);
    file_put_contents($reportFile, json_encode($out, JSON_PRETTY_PRINT));
    println('Signature quarantine complete. Files quarantined: ' . count($out['quarantined']));
    println('Report: ' . $reportFile);
    exit(0);
}

println('Unknown mode. Use --mode=uploads-new or --mode=signatures');
exit(1);

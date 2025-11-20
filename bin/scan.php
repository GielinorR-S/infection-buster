#!/usr/bin/env php
<?php
// Autoload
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

use App\Signatures;
use App\Scanner;
use App\Quarantine;
use App\Reporter;

$config = require $root . '/config/config.php';

function println($msg='') { fwrite(STDOUT, $msg . PHP_EOL); }

$longopts = [
    'path::',
    'paths::',
    'home',
    'preset::',
    'include-node',
    'include-git',
    'include-hidden',
    'report::',
    'quarantine-dir::',
    'extensions::',
    'exclude::',
    'threshold::',
    'delete::',
    'quarantine::',
    'restore::',
    'archive-entry-threshold::'
];
$opt = getopt('', $longopts);

if (isset($opt['help'])) {
    println("Usage: php bin/scan.php [--path=DIR] [--paths=DIR1,DIR2] [--home] [--preset=home|public_html|parent] [--report=FILE] [--extensions=php,js] [--exclude=vendor,node_modules,storage] [--threshold=5] [--delete] [--quarantine] [--quarantine-dir=DIR] [--restore=ID|all]");
    exit(0);
}

if (isset($opt['restore'])) {
    $qid = $opt['restore'];
    $qd = $opt['quarantine-dir'] ?? ($config['PATHS']['QUARANTINE_DIR'] ?? ($root . '/storage/quarantine'));
    $q = new Quarantine($qd);
    if ($qid === 'all') {
        $n = 0; $ok = 0;
        foreach (glob($qd . DIRECTORY_SEPARATOR . '*.json') as $meta) {
            $id = basename($meta, '.json');
            $n++;
            if ($q->restore($id)) $ok++;
        }
        println("Restored $ok of $n quarantined files.");
    } else {
        $ok = $q->restore($qid);
        println($ok ? 'Restored ' . $qid : 'Restore failed for ' . $qid);
    }
    exit(0);
}

$path = $opt['path'] ?? null;
$pathsOpt = isset($opt['paths']) ? array_filter(array_map('trim', explode(',', $opt['paths']))) : [];

// Helper: detect account home directory on typical shared hosting
function detect_home_dir(string $root): ?string {
    // 1) ENV HOME
    $home = getenv('HOME');
    if ($home && is_dir($home)) return realpath($home) ?: $home;
    // 2) posix
    if (function_exists('posix_getpwuid')) {
        $info = @posix_getpwuid(@getmyuid());
        if (!empty($info['dir']) && is_dir($info['dir'])) return realpath($info['dir']) ?: $info['dir'];
    }
    // 3) Guess from public_html path segment
    $r = realpath($root) ?: $root;
    $parts = preg_split('#[\\/]+#', $r);
    $idx = array_search('public_html', array_map('strtolower', $parts), true);
    if ($idx !== false && $idx >= 1) {
        $guess = implode(DIRECTORY_SEPARATOR, array_slice($parts, 0, $idx));
        if ($guess && is_dir($guess)) return $guess;
    }
    // 4) Fallback to parent of root
    $parent = dirname($r);
    return is_dir($parent) ? $parent : null;
}

// Resolve scan roots
$preset = isset($opt['preset']) ? strtolower((string)$opt['preset']) : null;
$scanRoots = [];
if (!empty($pathsOpt)) {
    foreach ($pathsOpt as $p) if ($p) $scanRoots[] = $p;
}
if ($path) $scanRoots[] = $path;
if (!empty($opt['home']) || $preset === 'home') {
    $home = detect_home_dir($root);
    if ($home) $scanRoots[] = $home;
}
if ($preset === 'public_html') {
    $home = detect_home_dir($root);
    if ($home && is_dir($home . DIRECTORY_SEPARATOR . 'public_html')) $scanRoots[] = $home . DIRECTORY_SEPARATOR . 'public_html';
}
if ($preset === 'parent' || empty($scanRoots)) {
    // default to parent of app directory
    $scanRoots[] = dirname($root);
}
// Deduplicate and normalize
$scanRoots = array_values(array_unique(array_map(function($p){ return rtrim((string)$p, DIRECTORY_SEPARATOR); }, $scanRoots)));
$reportFile = $opt['report'] ?? ($config['PATHS']['REPORTS_DIR'] . '/scan-' . date('Ymd-His') . '.json');
$extensions = isset($opt['extensions']) ? array_filter(array_map('trim', explode(',', $opt['extensions']))) : ($config['SCAN_DEFAULTS']['extensions'] ?? ['php']);
$exclude = isset($opt['exclude']) ? array_filter(array_map('trim', explode(',', $opt['exclude']))) : ($config['SCAN_DEFAULTS']['exclude'] ?? []);
// Convenience toggles
if (array_key_exists('include-node', $opt)) {
    $exclude = array_values(array_filter($exclude, function($d){ return $d !== 'node_modules'; }));
}
if (array_key_exists('include-git', $opt)) {
    $exclude = array_values(array_filter($exclude, function($d){ return $d !== '.git' && $d !== '.github'; }));
}
if (array_key_exists('include-hidden', $opt)) {
    $exclude = array_values(array_filter($exclude, function($d){ return strpos($d, '.') !== 0; }));
}
$threshold = isset($opt['threshold']) ? (int)$opt['threshold'] : ($config['SCAN_DEFAULTS']['threshold'] ?? 5);
$delete = array_key_exists('delete', $opt); // presence indicates true
$doQuarantine = array_key_exists('quarantine', $opt);
$quarantineDir = $opt['quarantine-dir'] ?? ($config['PATHS']['QUARANTINE_DIR'] ?? ($root . '/storage/quarantine'));
$archiveEntryThreshold = isset($opt['archive-entry-threshold']) ? (int)$opt['archive-entry-threshold'] : (int)($config['SCAN_DEFAULTS']['archive_entry_threshold'] ?? 200);

println("Infection Buster - scanning roots:");
foreach ($scanRoots as $i => $p) { println("  [" . ($i+1) . "] " . $p); }
println("Extensions: " . implode(',', $extensions) . " | exclude: " . implode(',', $exclude) . " | threshold: $threshold");
println($delete ? "Action: DELETE infected files" : ($doQuarantine ? "Action: QUARANTINE infected files" : "Action: REPORT only"));
println("Archive entries threshold: " . $archiveEntryThreshold);

$sigFile = $config['PATHS']['SIGNATURES_FILE'] ?? ($root . '/signatures/patterns.json');
$signatures = Signatures::fromFile($sigFile);
$options = [
    'extensions' => $extensions,
    'exclude' => $exclude,
    'max_file_size_bytes' => (int)($config['SCAN_DEFAULTS']['max_file_size_bytes'] ?? 2 * 1024 * 1024),
    'threshold' => $threshold,
    'delete' => $delete,
    'quarantine' => $doQuarantine,
    'archive_entry_threshold' => $archiveEntryThreshold,
];
$q = $doQuarantine ? new Quarantine($quarantineDir) : null;

$scanner = new Scanner($signatures, $options, $q);
$results = [];
foreach ($scanRoots as $rootPath) {
    $res = $scanner->scan($rootPath);
    // Prefix relative paths with root label if scanning multiple roots
    if (count($scanRoots) > 1) {
        foreach ($res as &$r) {
            $r['relative'] = ltrim(basename($rootPath) . '/' . $r['relative'], '/');
        }
        unset($r);
    }
    $results = array_merge($results, $res);
}

$reporter = new Reporter();
$reporter->writeJson($results, $reportFile);
$summary = Reporter::summarize($results);

println("Scanned: {$summary['scanned']} | Flagged: {$summary['flagged']} | Quarantined: {$summary['quarantined']}");
println("Report written to: $reportFile");

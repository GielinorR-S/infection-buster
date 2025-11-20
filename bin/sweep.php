#!/usr/bin/env php
<?php
// Full-account sweep orchestrator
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

use App\Signatures;
use App\Scanner;
use App\Quarantine;
use App\Reporter;
use App\Util\FileIterator;

function println($s=''){ fwrite(STDOUT, $s . PHP_EOL); }

$config = require $root . '/config/config.php';

$long = [
    'path::', // default: detected home or parent
    'home',
    'report::',
    'include-node',
    'include-git',
    'include-hidden',
    'since-hours::',
    'threshold::',
];
$opt = getopt('', $long);

// Detect home directory typical for shared hosting
function detect_home_dir(string $root): ?string {
    $home = getenv('HOME');
    if ($home && is_dir($home)) return realpath($home) ?: $home;
    if (function_exists('posix_getpwuid')) {
        $info = @posix_getpwuid(@getmyuid());
        if (!empty($info['dir']) && is_dir($info['dir'])) return realpath($info['dir']) ?: $info['dir'];
    }
    $r = realpath($root) ?: $root;
    $parts = preg_split('#[\\/]+#', $r);
    $idx = array_search('public_html', array_map('strtolower', $parts), true);
    if ($idx !== false && $idx >= 1) {
        $guess = implode(DIRECTORY_SEPARATOR, array_slice($parts, 0, $idx));
        if ($guess && is_dir($guess)) return $guess;
    }
    $parent = dirname($r);
    return is_dir($parent) ? $parent : null;
}

$target = $opt['path'] ?? (array_key_exists('home', $opt) ? (detect_home_dir($root) ?: dirname($root)) : dirname($root));
$reportBase = $opt['report'] ?? ($config['PATHS']['REPORTS_DIR'] . '/sweep-' . date('Ymd-His'));
$reportJson = $reportBase . '.json';
$reportTxt = $reportBase . '.txt';
$forensicsJson = $reportBase . '-forensics.json';
$hardeningJson = $reportBase . '-hardening.json';
@mkdir(dirname($reportJson), 0755, true);

println('Sweep target: ' . $target);
println('This may take a while on large accounts...');

// 1) Signature scan - everything, include node/git/hidden toggles
$extensions = ['*'];
$exclude = $config['SCAN_DEFAULTS']['exclude'] ?? ['vendor','node_modules','storage','.git','.idea','.vscode'];
if (array_key_exists('include-node', $opt)) $exclude = array_values(array_filter($exclude, function($d){ return $d !== 'node_modules'; }));
if (array_key_exists('include-git', $opt)) $exclude = array_values(array_filter($exclude, function($d){ return $d !== '.git' && $d !== '.github'; }));
if (array_key_exists('include-hidden', $opt)) $exclude = array_values(array_filter($exclude, function($d){ return strpos($d, '.') !== 0; }));

$sigFile = $config['PATHS']['SIGNATURES_FILE'] ?? ($root . '/signatures/patterns.json');
$signatures = Signatures::fromFile($sigFile);
$scanner = new Scanner($signatures, [
    'extensions' => $extensions,
    'exclude' => $exclude,
    'max_file_size_bytes' => (int)($config['SCAN_DEFAULTS']['max_file_size_bytes'] ?? 2 * 1024 * 1024),
    'threshold' => isset($opt['threshold']) ? (int)$opt['threshold'] : (int)($config['SCAN_DEFAULTS']['threshold'] ?? 5),
    'quarantine' => false,
], null);
$scanResults = $scanner->scan($target);
$reporter = new Reporter();
$reporter->writeJson($scanResults, $reportJson);
$summary = Reporter::summarize($scanResults);
println("Scan: scanned {$summary['scanned']} | flagged {$summary['flagged']}");

// 2) Forensics - recent changes + hotspots
$since = isset($opt['since-hours']) ? max(1,(int)$opt['since-hours']) : 72;
$cmdForensics = 'php ' . escapeshellarg($root . '/bin/forensics.php')
    . ' --path=' . escapeshellarg($target)
    . ' --since-hours=' . (int)$since
    . ' --hotspots --hotspot-threshold=500'
    . ' --extensions=*'
    . ' --report=' . escapeshellarg($forensicsJson);
// Respect include toggles: remove excludes via flags
if (array_key_exists('include-node', $opt)) $cmdForensics .= ' --exclude=vendor,storage,.idea,.vscode';
if (array_key_exists('include-git', $opt)) $cmdForensics .= ' --exclude=vendor,storage,.idea,.vscode';
println('Running forensics...');
$forensicsOut = function_exists('shell_exec') ? @shell_exec($cmdForensics . ' 2>&1') : null;

// 3) Hardening audit
println('Running hardening audit...');
$cmdHard = 'php ' . escapeshellarg($root . '/bin/hardening.php') . ' ' . escapeshellarg($target) . ' ' . escapeshellarg($hardeningJson);
$hardOut = function_exists('shell_exec') ? @shell_exec($cmdHard . ' 2>&1') : null;

// 4) Write a concise text summary for easy copy/paste
$lines = [];
$lines[] = 'INFECTION BUSTER - SWEEP SUMMARY';
$lines[] = 'When: ' . date('Y-m-d H:i:s');
$lines[] = 'Target: ' . $target;
$lines[] = '';
$lines[] = '--- Signature Scan ---';
$lines[] = 'Scanned: ' . $summary['scanned'] . ' | Flagged: ' . $summary['flagged'] . ' | Quarantined: ' . $summary['quarantined'];
$lines[] = 'Scan JSON: ' . $reportJson;

// Top 30 flagged files by score
$top = $scanResults;
usort($top, function($a,$b){ return ($b['score'] <=> $a['score']); });
$top = array_slice(array_values(array_filter($top, function($r){ return !empty($r['flagged']); })), 0, 30);
$lines[] = '';
$lines[] = 'Top flagged files (by score):';
foreach ($top as $r) {
    $lines[] = sprintf(' - %s | score=%d | size=%d', $r['path'], (int)$r['score'], (int)$r['size']);
}

// Time buckets for flagged files to spot "overnight" spikes
$flagged = array_values(array_filter($scanResults, function($r){ return !empty($r['flagged']); }));
if (!empty($flagged)) {
    // Oldest/newest flagged
    $flaggedByMtime = $flagged;
    foreach ($flaggedByMtime as &$f) {
        $f['mtime'] = @filemtime($f['path']);
    }
    unset($f);
    usort($flaggedByMtime, function($a,$b){ return ($a['mtime'] <=> $b['mtime']); });
    $lines[] = '';
    $lines[] = 'Oldest flagged (10):';
    foreach (array_slice($flaggedByMtime, 0, 10) as $r) {
        $ts = $r['mtime'] ? date('Y-m-d H:i:s', $r['mtime']) : 'n/a';
        $lines[] = sprintf(' - %s | mtime=%s | score=%d', $r['path'], $ts, (int)$r['score']);
    }
    $lines[] = 'Newest flagged (10):';
    foreach (array_slice(array_reverse($flaggedByMtime), 0, 10) as $r) {
        $ts = $r['mtime'] ? date('Y-m-d H:i:s', $r['mtime']) : 'n/a';
        $lines[] = sprintf(' - %s | mtime=%s | score=%d', $r['path'], $ts, (int)$r['score']);
    }

    // Buckets by month
    $bucket = [];
    foreach ($flaggedByMtime as $r) {
        $key = $r['mtime'] ? date('Y-m', $r['mtime']) : 'unknown';
        $bucket[$key] = ($bucket[$key] ?? 0) + 1;
    }
    ksort($bucket);
    $lines[] = '';
    $lines[] = 'Flagged count by month:';
    foreach ($bucket as $ym=>$cnt) {
        $lines[] = sprintf(' - %s: %d', $ym, (int)$cnt);
    }
}

// Forensics summary if available
if (is_file($forensicsJson)) {
    $fj = json_decode((string)file_get_contents($forensicsJson), true) ?: [];
    $lines[] = '';
    $lines[] = '--- Forensics ---';
    $lines[] = 'Recent scanned: ' . (int)($fj['scanned_recent'] ?? 0) . ' in last ' . $since . 'h';
    if (!empty($fj['top_dirs'])) {
        $lines[] = 'Top dirs by new/changed files:';
        $i = 0;
        foreach ($fj['top_dirs'] as $dir=>$cnt) { $lines[] = sprintf(' * %s: %d', $dir, (int)$cnt); if (++$i>=10) break; }
    }
    if (!empty($fj['suspicious'])) {
        $lines[] = 'Suspicious (cheap heuristics):';
        foreach (array_slice($fj['suspicious'], 0, 30) as $s) {
            $lines[] = ' - ' . ($s['path'] ?? '') . ' [' . ($s['reason'] ?? '') . ']';
        }
    }
    $lines[] = 'Forensics JSON: ' . $forensicsJson;
}

// Hardening summary if available
if (is_file($hardeningJson)) {
    $hj = json_decode((string)file_get_contents($hardeningJson), true) ?: [];
    $lines[] = '';
    $lines[] = '--- Hardening ---';
    if (!empty($hj['php_files_in_uploads'])) $lines[] = 'PHP in uploads: ' . count($hj['php_files_in_uploads']);
    if (!empty($hj['world_writable'])) $lines[] = 'World-writable entries: ' . count($hj['world_writable']);
    if (!empty($hj['git_dirs'])) $lines[] = '.git/.github found under web paths: ' . count($hj['git_dirs']);
    $lines[] = 'Hardening JSON: ' . $hardeningJson;
}

// Optional: process snapshot (best effort)
if (function_exists('shell_exec')) {
    $lines[] = '';
    $lines[] = '--- Process snapshot (best effort) ---';
    $uname = @shell_exec('whoami 2>/dev/null');
    $uname = $uname ? trim($uname) : get_current_user();
    $ps = @shell_exec('ps -u ' . escapeshellarg($uname) . ' 2>/dev/null');
    if (!$ps) $ps = @shell_exec('ps aux 2>/dev/null');
    if ($ps) {
        $rows = preg_split('/\r?\n/', trim($ps));
        $lines[] = 'Total lines: ' . count($rows);
        // Show suspicious-looking ones
        $susp = [];
        foreach ($rows as $row) {
            if (preg_match('/(xmrig|monero|stratum\+tcp|node |wget |curl |python |php )/i', $row)) {
                $susp[] = $row;
            }
        }
        if (!empty($susp)) {
            $lines[] = 'Suspicious processes:';
            foreach (array_slice($susp, 0, 20) as $r) $lines[] = ' - ' . $r;
        }
    } else {
        $lines[] = 'ps output not available on this host.';
    }
}

file_put_contents($reportTxt, implode(PHP_EOL, $lines) . PHP_EOL);
println('Summary written: ' . $reportTxt);
println('Done.');

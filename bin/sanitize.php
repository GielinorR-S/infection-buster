#!/usr/bin/env php
<?php
// Minimal sanitizer to strip high-confidence malicious constructs from PHP files
// Usage examples:
//   php bin/sanitize.php --src=C:/path/to/quarantined.php --dst=C:/path/to/original.php --apply
//   php bin/sanitize.php --src "C:/a.php,C:/b.php" --dst "C:/a.clean.php,C:/b.clean.php" --apply

$root = realpath(__DIR__ . '/..');

function println($s=''){ fwrite(STDOUT, $s . PHP_EOL); }

$long = [ 'src:', 'dst:', 'apply', 'report::' ];
$opt = getopt('', $long);

if (!isset($opt['src']) || !isset($opt['dst'])) {
    println('Usage: php bin/sanitize.php --src=SRC_FILE[,SRC_FILE2...] --dst=DST_FILE[,DST_FILE2...] [--apply] [--report=FILE]');
    exit(1);
}

$srcs = array_map('trim', explode(',', $opt['src']));
$dsts = array_map('trim', explode(',', $opt['dst']));
if (count($srcs) !== count($dsts)) {
    println('Error: --src and --dst must have the same number of entries.');
    exit(1);
}

$apply = array_key_exists('apply', $opt);
$report = $opt['report'] ?? ($root . '/storage/reports/sanitize-' . date('Ymd-His') . '.json');

// High-confidence malicious patterns to comment out
$blockPatterns = [
    'obf:eval_base64'       => '/\beval\s*\(\s*base64_decode\s*\(/i',
    'obf:gzinflate_base64'  => '/gzinflate\s*\(\s*base64_decode\s*\(/i',
    'exec:system'           => '/\bsystem\s*\(/i',
    'exec:shell_exec'       => '/\bshell_exec\s*\(/i',
    // ensure we do NOT match object or static method calls like $pdo->exec( or PDO::exec(
    'exec:exec'             => '/(?<!->)(?<!::)\bexec\s*\(/i',
    'exec:passthru'         => '/\bpassthru\s*\(/i',
    'exec:proc_open'        => '/\bproc_open\s*\(/i',
];

// Suspicious but sometimes legitimate; we only flag in report (don’t alter):
$warnPatterns = [
    'write:file_put_contents' => '/\bfile_put_contents\s*\(/i',
    'write:fwrite'            => '/\bfwrite\s*\(/i',
    'write:rename'            => '/\brename\s*\(/i',
];

$summary = [ 'jobs' => [] ];

foreach ($srcs as $idx => $src) {
    $dst = $dsts[$idx];
    $job = [ 'src' => $src, 'dst' => $dst, 'changed' => false, 'removed_lines' => [], 'warnings' => [] ];
    if (!is_file($src)) {
        $job['error'] = 'Source not found';
        $summary['jobs'][] = $job;
        continue;
    }
    $data = @file_get_contents($src);
    if ($data === false) {
        $job['error'] = 'Failed to read source';
        $summary['jobs'][] = $job;
        continue;
    }

    $lines = preg_split("/\r\n|\r|\n/", $data);
    $outLines = [];
    foreach ($lines as $ln => $line) {
        $original = $line;
        $blocked = false; $reasons = [];
        foreach ($blockPatterns as $label => $rx) {
            set_error_handler(function(){});
            $m = @preg_match($rx, $line);
            restore_error_handler();
            if ($m === 1) { $blocked = true; $reasons[] = $label; }
        }
        if ($blocked) {
            $job['changed'] = true;
            $job['removed_lines'][] = [ 'line' => $ln + 1, 'content' => $original, 'reason' => implode(',', $reasons) ];
            $outLines[] = '// [IB-REMOVED ' . implode(',', $reasons) . '] ' . $original;
            continue;
        }
        // warnings only
        foreach ($warnPatterns as $label => $rx) {
            set_error_handler(function(){});
            $m = @preg_match($rx, $line);
            restore_error_handler();
            if ($m === 1) {
                $job['warnings'][] = [ 'line' => $ln + 1, 'content' => $original, 'label' => $label ];
            }
        }
        $outLines[] = $line;
    }

    $clean = implode(PHP_EOL, $outLines);
    if ($apply) {
        // Ensure destination directory exists
        $dstDir = dirname($dst);
        if (!is_dir($dstDir)) @mkdir($dstDir, 0755, true);
        $ok = @file_put_contents($dst, $clean);
        if ($ok === false) {
            $job['error'] = 'Failed to write destination';
        } else {
            $job['written_bytes'] = strlen($clean);
        }
    }
    $summary['jobs'][] = $job;
}

@mkdir(dirname($report), 0755, true);
file_put_contents($report, json_encode($summary, JSON_PRETTY_PRINT));
println('Sanitize report: ' . $report);
foreach ($summary['jobs'] as $j) {
    if (isset($j['error'])) {
        println(' - ' . $j['src'] . ' -> ERROR: ' . $j['error']);
    } else {
        println(' - ' . $j['src'] . ' -> ' . $j['dst'] . ' | changed: ' . ($j['changed'] ? 'yes' : 'no') . ' | warnings: ' . count($j['warnings']));
    }
}

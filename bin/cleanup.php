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

function println($s=''){ fwrite(STDOUT, $s . PHP_EOL); }

$long = [
    'path::',
    'target::', // node_modules (more in future)
    'mode::',   // list|quarantine|delete
    'extensions::', // for quarantine only
    'report::',
    'confirm', // required for delete
];
$opt = getopt('', $long);

$path = $opt['path'] ?? dirname($root);
$target = strtolower($opt['target'] ?? 'node_modules');
$mode = strtolower($opt['mode'] ?? 'list');
$report = $opt['report'] ?? ($root . '/storage/reports/cleanup-' . $target . '-' . $mode . '-' . date('Ymd-His') . '.json');
$extensions = isset($opt['extensions']) ? array_filter(array_map('trim', explode(',', $opt['extensions']))) : ['php','phtml','php5','php7','sh','js'];
$confirm = array_key_exists('confirm', $opt);

if ($target !== 'node_modules') {
    println('Supported --target values: node_modules');
    exit(1);
}

println("Cleanup target: $target | mode: $mode | path: $path");

// Find node_modules directories
$foundDirs = [];
$it = new RecursiveIteratorIterator(
    new RecursiveDirectoryIterator($path, FilesystemIterator::SKIP_DOTS | FilesystemIterator::FOLLOW_SYMLINKS),
    RecursiveIteratorIterator::SELF_FIRST
);
foreach ($it as $info) {
    /** @var SplFileInfo $info */
    if ($info->isDir() && strtolower($info->getFilename()) === 'node_modules') {
        $foundDirs[] = $info->getPathname();
    }
}

$out = [
    'target' => $target,
    'mode' => $mode,
    'path' => $path,
    'found_dirs' => $foundDirs,
    'stats' => [ 'dirs' => count($foundDirs), 'files_listed' => 0, 'files_quarantined' => 0, 'dirs_deleted' => 0 ],
];

if ($mode === 'list') {
    $list = [];
    foreach ($foundDirs as $d) {
        $files = [];
        $rii = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($d, FilesystemIterator::SKIP_DOTS));
        foreach ($rii as $f) {
            if ($f->isFile()) {
                $files[] = [ 'path' => $f->getPathname(), 'size' => (int)$f->getSize() ];
            }
        }
        $out['stats']['files_listed'] += count($files);
        $list[] = [ 'dir' => $d, 'files' => $files ];
    }
    $out['list'] = $list;
    @mkdir(dirname($report), 0755, true);
    file_put_contents($report, json_encode($out, JSON_PRETTY_PRINT));
    println('Report written: ' . $report);
    println('Node modules directories found: ' . count($foundDirs));
    println('Total files listed: ' . $out['stats']['files_listed']);
    exit(0);
}

if ($mode === 'quarantine') {
    $q = new Quarantine($root . '/storage/quarantine');
    $quarantined = [];
    $exts = array_map('strtolower', $extensions);
    foreach ($foundDirs as $d) {
        $rii = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($d, FilesystemIterator::SKIP_DOTS));
        foreach ($rii as $f) {
            if (!$f->isFile()) continue;
            $ext = strtolower(pathinfo($f->getFilename(), PATHINFO_EXTENSION));
            if (!in_array($ext, $exts, true)) continue;
            $id = $q->move($f->getPathname());
            if ($id) {
                $quarantined[] = [ 'path' => $f->getPathname(), 'id' => $id ];
                $out['stats']['files_quarantined']++;
            }
        }
    }
    $out['quarantined'] = $quarantined;
    @mkdir(dirname($report), 0755, true);
    file_put_contents($report, json_encode($out, JSON_PRETTY_PRINT));
    println('Files quarantined: ' . $out['stats']['files_quarantined'] . ' (extensions: ' . implode(',', $extensions) . ')');
    println('Report written: ' . $report);
    exit(0);
}

if ($mode === 'delete') {
    if (!$confirm) {
        println('Refusing to delete without --confirm. Re-run with --confirm to proceed.');
        exit(1);
    }
    $deleted = 0; $errors = 0;
    foreach ($foundDirs as $d) {
        // Recursively remove directory
        $rii = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($d, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST);
        foreach ($rii as $f) {
            $p = $f->getPathname();
            if ($f->isDir()) { @rmdir($p); } else { @unlink($p); }
        }
        if (@rmdir($d)) { $deleted++; } else { $errors++; }
    }
    $out['stats']['dirs_deleted'] = $deleted;
    $out['stats']['errors'] = $errors;
    @mkdir(dirname($report), 0755, true);
    file_put_contents($report, json_encode($out, JSON_PRETTY_PRINT));
    println("node_modules removed: $deleted | errors: $errors");
    println('Report written: ' . $report);
    exit(0);
}

println('Unknown --mode. Use list|quarantine|delete');
exit(1);

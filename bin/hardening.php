#!/usr/bin/env php
<?php
$root = realpath(__DIR__ . '/..');

function println($s=''){ fwrite(STDOUT, $s . PHP_EOL); }

$path = $argv[1] ?? dirname($root); // default scan parent of app dir
$report = $argv[2] ?? ($root . '/storage/reports/hardening-' . date('Ymd-His') . '.json');

println('Hardening audit for: ' . $path);

$checks = [];

// PHP settings
$checks['php'] = [
    'version' => PHP_VERSION,
    'expose_php' => ini_get('expose_php'),
    'display_errors' => ini_get('display_errors'),
    'disable_functions' => ini_get('disable_functions'),
    'open_basedir' => ini_get('open_basedir'),
    'session.use_strict_mode' => ini_get('session.use_strict_mode'),
    'session.cookie_httponly' => ini_get('session.cookie_httponly'),
];

$recommend = [];
if ((int)($checks['php']['session.use_strict_mode'] ?? 0) !== 1) $recommend[] = 'Enable session.use_strict_mode=1';
if ((int)($checks['php']['session.cookie_httponly'] ?? 0) !== 1) $recommend[] = 'Enable session.cookie_httponly=1';
if ((string)($checks['php']['expose_php'] ?? '1') !== '0') $recommend[] = 'Set expose_php=Off';
if (stripos((string)$checks['php']['disable_functions'], 'shell_exec') === false) $recommend[] = 'Disable dangerous functions for web UI via .user.ini';
$checks['recommendations'] = $recommend;

// Find uploads/images-like directories and check for PHP files inside
$uploadDirs = [];
$phpInUploads = [];
$rii = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($path, FilesystemIterator::SKIP_DOTS));
foreach ($rii as $info) {
    /** @var SplFileInfo $info */
    if ($info->isDir()) continue;
    $relPath = str_replace(rtrim($path, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR, '', $info->getPathname());
    $dir = dirname($relPath);
    if (preg_match('/(^|\/)(uploads?|images?|media|wp-content\/uploads)(\/|$)/i', $dir)) {
        $uploadDirs[$dir] = true;
        if (preg_match('/\.(php|phtml|php[0-9]+)$/i', $info->getFilename())) {
            $phpInUploads[] = $relPath;
        }
    }
}
$checks['upload_dirs_detected'] = array_keys($uploadDirs);
$checks['php_files_in_uploads'] = $phpInUploads;

// World-writable files/dirs (0777/0666)
$worldWritable = [];
$rii2 = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($path, FilesystemIterator::SKIP_DOTS));
foreach ($rii2 as $info) {
    /** @var SplFileInfo $info */
    $perm = @fileperms($info->getPathname());
    if ($perm === false) continue;
    $mask = $perm & 0x01ff; // lower 9 bits
    if ($info->isDir()) {
        if (($mask & 0x0002) || $mask === 0x01ff) { // group/other write
            $worldWritable[] = ['type'=>'dir','path'=>$info->getPathname(),'perm'=>sprintf('%o',$mask)];
        }
    } else {
        if (($mask & 0x0002) || ($mask & 0x0004) || $mask === 0x01b6) { // 666
            if (($mask & 0x0010) || ($mask & 0x0001)) { /* ignore exec bits here */ }
            $worldWritable[] = ['type'=>'file','path'=>$info->getPathname(),'perm'=>sprintf('%o',$mask)];
        }
    }
}
$checks['world_writable'] = $worldWritable;

// Detect .git/.github presence under web paths
$gitDirs = [];
foreach (['.git','/.git/','.github'] as $needle) {
    $it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($path, FilesystemIterator::SKIP_DOTS));
    foreach ($it as $info) {
        if ($info->isDir() && stripos($info->getPathname(), DIRECTORY_SEPARATOR . trim($needle,'/') . DIRECTORY_SEPARATOR) !== false) {
            $gitDirs[] = $info->getPathname();
        }
    }
}
$checks['git_dirs'] = array_values(array_unique($gitDirs));

// Cron check (best-effort)
$crontab = null;
if (function_exists('shell_exec')) {
    $crontab = @shell_exec('crontab -l 2>&1');
}
$checks['crontab'] = $crontab;

@mkdir(dirname($report), 0755, true);
file_put_contents($report, json_encode($checks, JSON_PRETTY_PRINT));
println('Hardening report written: ' . $report);
println('Uploads with PHP: ' . count($phpInUploads));
println('World-writable entries: ' . count($worldWritable));
if (!empty($recommend)) {
    println('Recommendations:');
    foreach ($recommend as $r) println(' - ' . $r);
}

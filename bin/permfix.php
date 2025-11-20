#!/usr/bin/env php
<?php
$root = realpath(__DIR__ . '/..');
function println($s=''){ fwrite(STDOUT, $s . PHP_EOL); }

$long = [
    'path::',
    'files-mode::',
    'dirs-mode::',
    'exclude::',
    'dry-run',
];
$opt = getopt('', $long);
$path = $opt['path'] ?? dirname($root);
$fileMode = isset($opt['files-mode']) ? octdec(ltrim($opt['files-mode'],'0')) : 0644;
$dirMode = isset($opt['dirs-mode']) ? octdec(ltrim($opt['dirs-mode'],'0')) : 0755;
$exclude = isset($opt['exclude']) ? array_filter(array_map('trim', explode(',', $opt['exclude']))) : ['vendor','node_modules','storage','.git','.idea','.vscode'];
$dry = array_key_exists('dry-run', $opt);

println('PermFix: path=' . $path . ' files=' . decoct($fileMode) . ' dirs=' . decoct($dirMode) . ($dry ? ' (dry-run)' : ''));

$excludeSet = array_flip($exclude);
$iter = new RecursiveIteratorIterator(
    new RecursiveCallbackFilterIterator(
        new RecursiveDirectoryIterator($path, FilesystemIterator::SKIP_DOTS | FilesystemIterator::FOLLOW_SYMLINKS),
        function ($current) use ($excludeSet) {
            $name = $current->getFilename();
            if ($current->isDir() && isset($excludeSet[$name])) return false;
            return true;
        }
    ),
    RecursiveIteratorIterator::SELF_FIRST
);

$changed = 0; $errors = 0; $checked = 0;
foreach ($iter as $info) {
    /** @var SplFileInfo $info */
    $checked++;
    $pathName = $info->getPathname();
    $targetMode = $info->isDir() ? $dirMode : $fileMode;
    $perm = @fileperms($pathName);
    if ($perm === false) { $errors++; continue; }
    $cur = $perm & 0777;
    if ($cur !== $targetMode) {
        if (!$dry) {
            if (@chmod($pathName, $targetMode)) {
                $changed++;
            } else {
                $errors++;
            }
        } else {
            $changed++;
        }
    }
}

println("Checked: $checked | Changed: $changed | Errors: $errors");

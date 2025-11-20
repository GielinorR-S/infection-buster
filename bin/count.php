#!/usr/bin/env php
<?php
// Quick file counter with breakdowns
$root = realpath(__DIR__ . '/..');

function println($s=''){ fwrite(STDOUT, $s . PHP_EOL); }

$long = [
  'path::',
  'home',
  'report::',
  'include-node',
  'include-git',
  'include-hidden',
  'extensions::', // default '*'
  'exclude::',
];
$opt = getopt('', $long);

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
$reportBase = $opt['report'] ?? ($root . '/storage/reports/count-' . date('Ymd-His'));
$reportJson = $reportBase . '.json';
$reportTxt = $reportBase . '.txt';
@mkdir(dirname($reportJson), 0755, true);

$extensions = isset($opt['extensions']) ? array_filter(array_map('trim', explode(',', $opt['extensions']))) : ['*'];
$lowerExts = array_map('strtolower', $extensions);
$matchAll = in_array('*', $lowerExts, true) || in_array('all', $lowerExts, true);
$extPattern = '/\.(' . implode('|', array_map(function($e){ return preg_quote(ltrim(strtolower($e), '/.'), '/'); }, $extensions)) . ')$/i';

$exclude = isset($opt['exclude']) ? array_filter(array_map('trim', explode(',', $opt['exclude']))) : [];
if (!array_key_exists('include-node', $opt)) $exclude[] = 'node_modules';
if (!array_key_exists('include-git', $opt)) { $exclude[] = '.git'; $exclude[] = '.github'; }
// include-hidden flag removes default dot-exclusions; otherwise leave dot-dirs allowed but we still skip ones in $exclude
$excludeSet = array_flip(array_values(array_unique($exclude)));

println('Counting under: ' . $target);

$flags = FilesystemIterator::SKIP_DOTS | FilesystemIterator::FOLLOW_SYMLINKS;
if (defined('RecursiveDirectoryIterator::CATCH_GET_CHILD')) {
  $flags |= (int)constant('RecursiveDirectoryIterator::CATCH_GET_CHILD');
}

$iter = new RecursiveIteratorIterator(
  new RecursiveCallbackFilterIterator(
    new RecursiveDirectoryIterator($target, $flags),
    function ($current) use ($excludeSet) {
      try {
        $name = $current->getFilename();
        if ($current->isDir() && isset($excludeSet[$name])) return false;
      } catch (UnexpectedValueException $e) {
        return false;
      }
      return true;
    }
  ),
  RecursiveIteratorIterator::SELF_FIRST
);

$totalFiles = 0; $totalDirs = 0; $totalBytes = 0;
$byTop = []; $byExt = [];
$baseLen = strlen(rtrim($target, DIRECTORY_SEPARATOR)) + 1;

foreach ($iter as $info) {
  /** @var SplFileInfo $info */
  try {
    $isDir = $info->isDir();
  } catch (UnexpectedValueException $e) {
    continue;
  }
  $path = $info->getPathname();
  $rel = substr($path, $baseLen);
  $parts = $rel !== false ? explode(DIRECTORY_SEPARATOR, (string)$rel) : [];
  $bucket = count($parts) ? $parts[0] : basename($target);

  if ($isDir) {
    $totalDirs++;
    continue;
  }
  // file
  if (!$matchAll && !preg_match($extPattern, $path)) continue;
  $totalFiles++;
  $size = (int) @filesize($path);
  if ($size > 0) $totalBytes += $size;
  $byTop[$bucket] = ($byTop[$bucket] ?? 0) + 1;
  $ext = strtolower(pathinfo($path, PATHINFO_EXTENSION));
  $byExt[$ext] = ($byExt[$ext] ?? 0) + 1;
}

arsort($byTop); arsort($byExt);

$out = [
  'target' => $target,
  'counted_at' => date('c'),
  'total_files' => $totalFiles,
  'total_dirs' => $totalDirs,
  'total_bytes' => $totalBytes,
  'by_top_level' => $byTop,
  'by_extension' => array_slice($byExt, 0, 100, true),
  'extensions_filter' => $extensions,
  'exclude' => array_keys($excludeSet),
];

file_put_contents($reportJson, json_encode($out, JSON_PRETTY_PRINT));

$lines = [];
$lines[] = 'INFECTION BUSTER - FILE COUNT';
$lines[] = 'When: ' . date('Y-m-d H:i:s');
$lines[] = 'Target: ' . $target;
$lines[] = '';
$lines[] = 'Total files: ' . number_format($totalFiles);
$lines[] = 'Total directories: ' . number_format($totalDirs);
$lines[] = 'Total size: ' . number_format($totalBytes) . ' bytes';
$lines[] = '';
$lines[] = 'Top-level breakdown (top 20):';
$i=0; foreach ($byTop as $k=>$v) { $lines[] = sprintf(' - %s: %s', $k, number_format($v)); if (++$i>=20) break; }
$lines[] = '';
$lines[] = 'By extension (top 20):';
$i=0; foreach ($byExt as $k=>$v) { $lines[] = sprintf(' - .%s: %s', $k, number_format($v)); if (++$i>=20) break; }
$lines[] = '';
$lines[] = 'JSON: ' . $reportJson;

file_put_contents($reportTxt, implode(PHP_EOL, $lines) . PHP_EOL);

println('File count summary: ' . $reportTxt);
println('Done.');

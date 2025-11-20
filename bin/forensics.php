#!/usr/bin/env php
<?php
$root = realpath(__DIR__ . '/..');
$autoload = $root . '/vendor/autoload.php';
if (is_file($autoload)) {
    require $autoload;
}

function println($msg=''){ fwrite(STDOUT, $msg . PHP_EOL); }

$long = [
    'path::',
    'since-hours::',
    'limit::',
    'report::',
    'extensions::',
    'exclude::',
    'hotspots',
    'hotspot-threshold::',
    'between-start::',
    'between-end::',
    'hour::',
    'minute::',
    'tolerance-mins::',
];
$opt = getopt('', $long);

$path = $opt['path'] ?? dirname($root);
$sinceHours = isset($opt['since-hours']) ? max(0, (int)$opt['since-hours']) : 48;
$limit = isset($opt['limit']) ? max(1, (int)$opt['limit']) : 10000;
$reportFile = $opt['report'] ?? ($root . '/storage/reports/forensics-' . date('Ymd-His') . '.json');
$extensions = isset($opt['extensions']) ? array_filter(array_map('trim', explode(',', $opt['extensions']))) : ['*'];
$exclude = isset($opt['exclude']) ? array_filter(array_map('trim', explode(',', $opt['exclude']))) : ['vendor','node_modules','storage','.git','.idea','.vscode'];
$doHotspots = array_key_exists('hotspots', $opt);
$hotspotThreshold = isset($opt['hotspot-threshold']) ? max(1,(int)$opt['hotspot-threshold']) : 500;
// Time filters
$betweenStartStr = $opt['between-start'] ?? null;
$betweenEndStr = $opt['between-end'] ?? null;
$betweenStart = $betweenStartStr ? @strtotime($betweenStartStr) : null;
$betweenEnd = $betweenEndStr ? @strtotime($betweenEndStr) : null;
$hourFilter = isset($opt['hour']) ? max(0, min(23, (int)$opt['hour'])) : null;
$minuteFilter = isset($opt['minute']) ? max(0, min(59, (int)$opt['minute'])) : null;
$toleranceMins = isset($opt['tolerance-mins']) ? max(0, (int)$opt['tolerance-mins']) : 0;

println("Forensics - recent file changes in: $path");
println("Since last $sinceHours hours | limit: $limit | extensions: " . implode(',', $extensions));
if ($doHotspots) println("Hotspots threshold: $hotspotThreshold files per directory (total)");
if ($betweenStartStr || $betweenEndStr) {
    println('Between: ' . ($betweenStartStr ?? 'any') . ' and ' . ($betweenEndStr ?? 'any'));
}
if ($hourFilter !== null || $minuteFilter !== null) {
    println('Time-of-day filter: ' . ($hourFilter !== null ? ('hour=' . $hourFilter) : '') . ' ' . ($minuteFilter !== null ? ('minute=' . $minuteFilter . ', tol=' . $toleranceMins) : ''));
}

$lowerExts = array_map('strtolower', $extensions);
$matchAll = in_array('*', $lowerExts, true) || in_array('all', $lowerExts, true);
$extPattern = '/\.(' . implode('|', array_map(function($e){ return preg_quote(ltrim($e, '.'), '/'); }, $extensions)) . ')$/i';
$excludeSet = array_flip($exclude);
$cutoff = time() - ($sinceHours * 3600);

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

$recent = [];
$countsByDir = [];
$suspicious = [];
$patterns = [
    'phpInUploads' => '/uploads\/(?:\w+\/)*[^\/]+\.php$/i',
    'longRandomName' => '/[a-z0-9]{24,}\.(php|js|ico|png|jpg)$/i',
    'shebangBash' => '/^\#\!\/(?:usr\/bin\/env\s+)?(?:ba)?sh/m',
];

$scanned = 0;
foreach ($iter as $info) {
    /** @var SplFileInfo $info */
    if (!$info->isFile()) continue;
    $pathName = $info->getPathname();
    if (!$matchAll && !preg_match($extPattern, $pathName)) continue;
    $mtime = (int) $info->getMTime();
    // Time window logic: if between-start/end provided, use that window; otherwise use since-hours cutoff
    if ($betweenStart !== null || $betweenEnd !== null) {
        if ($betweenStart !== null && $mtime < $betweenStart) continue;
        if ($betweenEnd !== null && $mtime > $betweenEnd) continue;
    } else {
        if ($mtime < $cutoff) continue;
    }
    // Hour/minute of day filters
    if ($hourFilter !== null) {
        if ((int)date('G', $mtime) !== $hourFilter) continue;
    }
    if ($minuteFilter !== null) {
        $min = (int)date('i', $mtime);
        if ($toleranceMins > 0) {
            $diff = abs($min - $minuteFilter);
            $wrap = min($diff, 60 - $diff);
            if ($wrap > $toleranceMins) continue;
        } else {
            if ($min !== $minuteFilter) continue;
        }
    }

    $scanned++;
    $recent[] = [
        'path' => $pathName,
        'mtime' => $mtime,
        'size' => (int)$info->getSize(),
    ];
    // Dir bucket
    $parts = explode(DIRECTORY_SEPARATOR, str_replace(rtrim($path, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR, '', $pathName));
    $bucket = count($parts) ? $parts[0] : '.';
    $countsByDir[$bucket] = ($countsByDir[$bucket] ?? 0) + 1;

    // Suspicion checks (cheap)
    $rel = implode('/', $parts);
    if (preg_match($patterns['phpInUploads'], $rel)) {
        $suspicious[] = ['path'=>$pathName,'reason'=>'phpInUploads'];
    }
    if (preg_match($patterns['longRandomName'], basename($pathName))) {
        $suspicious[] = ['path'=>$pathName,'reason'=>'longRandomName'];
    }
    // Shebang bash or curl/wget strings near top
    $sample = @file_get_contents($pathName, false, null, 0, 4096);
    if ($sample !== false) {
        if (preg_match($patterns['shebangBash'], $sample)) {
            $suspicious[] = ['path'=>$pathName,'reason'=>'bashShebang'];
        } elseif (stripos($sample, 'curl http') !== false || stripos($sample, 'wget http') !== false) {
            $suspicious[] = ['path'=>$pathName,'reason'=>'curl/wget'];
        }
    }

    if (count($recent) >= $limit) break;
}

usort($recent, function($a,$b){ return $b['mtime'] <=> $a['mtime']; });
arsort($countsByDir);

$out = [
    'scanned_recent' => count($recent),
    'since_hours' => $sinceHours,
    'top_dirs' => array_slice($countsByDir, 0, 20, true),
    'recent' => $recent,
    'suspicious' => $suspicious,
];

@mkdir(dirname($reportFile), 0755, true);
file_put_contents($reportFile, json_encode($out, JSON_PRETTY_PRINT));

println('Wrote forensics report: ' . $reportFile);
println('Top directories by new/changed files:');
foreach (array_slice($countsByDir, 0, 10, true) as $dir=>$cnt) {
    println(" - {$dir}: {$cnt}");
}
println('Tip: inspect suspicious entries and compare with your CMS/plugin update timeline.');

if ($doHotspots) {
    println('Calculating hotspots (total file counts per top-level directory)...');
    $iter2 = new RecursiveIteratorIterator(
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
    $totalByDir = [];
    foreach ($iter2 as $info) {
        /** @var SplFileInfo $info */
        if (!$info->isFile()) continue;
        $pathName = $info->getPathname();
        if (!$matchAll && !preg_match($extPattern, $pathName)) continue;
        $parts = explode(DIRECTORY_SEPARATOR, str_replace(rtrim($path, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR, '', $pathName));
        $bucket = count($parts) ? $parts[0] : '.';
        $totalByDir[$bucket] = ($totalByDir[$bucket] ?? 0) + 1;
    }
    arsort($totalByDir);
    $hotspots = [];
    foreach ($totalByDir as $dir=>$cnt) {
        if ($cnt >= $hotspotThreshold) {
            $hotspots[$dir] = $cnt;
        }
    }
    $json = json_decode(file_get_contents($reportFile), true);
    $json['hotspots_threshold'] = $hotspotThreshold;
    $json['hotspots'] = array_slice($hotspots, 0, 50, true);
    file_put_contents($reportFile, json_encode($json, JSON_PRETTY_PRINT));
    println('Top hotspots:');
    foreach (array_slice($hotspots, 0, 10, true) as $dir=>$cnt) {
        println(" * {$dir}: {$cnt} files");
    }
}

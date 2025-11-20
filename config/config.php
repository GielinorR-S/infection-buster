<?php
return [
    // Set a strong password hash here. If null, a default hash for "change_me" is used at runtime
    'ADMIN_PASSWORD_HASH' => null,

    'PATHS' => [
        'ROOT' => dirname(__DIR__),
        'REPORTS_DIR' => __DIR__ . '/../storage/reports',
        'QUARANTINE_DIR' => __DIR__ . '/../storage/quarantine',
        'LOG_DIR' => __DIR__ . '/../storage/logs',
        'SIGNATURES_FILE' => __DIR__ . '/../signatures/patterns.json',
    ],

    'SCAN_DEFAULTS' => [
        // Include common non-PHP types to catch Node/crypto artifacts (package.json, config.json, .env, shell scripts, archives)
        'extensions' => ['php','phtml','phps','php5','php7','php8','inc','phar','js','json','html','htm','ico','sh','env','svg','txt','conf','ini','md','jpg','jpeg','png','zip','tar','tgz','gz'],
        'exclude' => ['vendor','node_modules','storage','.git','.idea','.vscode'],
        'max_file_size_bytes' => 2 * 1024 * 1024, // 2MB
        'threshold' => 5, // heuristic score to flag as infected
        'archive_entry_threshold' => 200,
    ],
];

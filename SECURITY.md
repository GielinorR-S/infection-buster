# Security Guidance

- Always run scans via SSH where possible. Web-triggered scans require enabling `shell_exec` which is discouraged on shared hosting.
- Change the default admin password immediately in `config/config.php` by setting `ADMIN_PASSWORD_HASH` to a strong hash.
- Keep your CMS, plugins, and themes up-to-date. Remove unused or abandoned extensions.
- Rotate all credentials (FTP/SSH, database, admin accounts) if a compromise is suspected.
- Review quarantine contents before deletion. False positives occur in heuristic scanning.
- Restrict write permissions on `public_html` and subdirectories where possible.

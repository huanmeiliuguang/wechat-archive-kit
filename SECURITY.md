# Security & Privacy Policy

## Local-Only Data Boundary

`wechat-archive-kit` is designed for **offline, local-first archival of your own WeChat history**.

- Never commit personal databases, official backup files, `.env.local`, keyring files, or extracted media to Git.
- Any WeChat 4.x V4 image decoding key must be supplied explicitly via local environment variables (`WECHAT_ARCHIVE_IMAGE_AES_KEY` and `WECHAT_ARCHIVE_IMAGE_XOR_KEY`); this repository contains no default keys.
- Built-in `local-ui` binds exclusively to loopback (`127.0.0.1`) in read-only mode.

## Reporting Bugs or Version Adaptation Issues

When opening an Issue, please include only synthetic or redacted information:

1. OS version, Python version, and Windows WeChat client version;
2. Command run and error category / traceback (redact all personal paths, account IDs, and chat content);
3. Minimal synthetic reproduction if applicable.

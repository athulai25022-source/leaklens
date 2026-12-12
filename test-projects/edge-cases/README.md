Edge cases for LeakLens.
- should-skip/: files the intake must skip (empty, huge, binary, minified, unsupported, lock, .d.ts)
- traps-should-not-flag/: safe code that looks scary. Expected: 0 findings.
- tricky-should-flag/: real issues in unusual shapes. Expected: findings.
- deep/: deeply nested file, CRLF + BOM, file name with spaces.

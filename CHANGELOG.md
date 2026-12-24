# Changelog

## [3.0.0](https://github.com/krystal/sshake/compare/v2.0.3...v3.0.0) (2026-12-24)


### ⚠ BREAKING CHANGES

* files written with write_data are now 0600, owned by the SSH user, instead of getting the SFTP server's default mode (usually 0644). Pass file_mode (for example `file_mode: 0o644`) when another user needs to read the file.
* Response#exit_code is nil when the server sends no exit status, including when a signal ends the command; it was 0. Response#exit_signal holds the signal name as a String instead of an Integer. Code that calls Integer methods on exit_code must handle nil; use success? to check whether a command succeeded.

### Features

* keep secrets out of logs, errors and recordings per command ([#5](https://github.com/krystal/sshake/issues/5)) ([16dd69f](https://github.com/krystal/sshake/commit/16dd69ff060c1257bebadc6e7081f3e6ce4fc9ec))


### Bug Fixes

* create write_data's temporary file owner-only ([#6](https://github.com/krystal/sshake/issues/6)) ([473e696](https://github.com/krystal/sshake/commit/473e696b27cf3f93902b3635c068560ee1585f95))
* end an interrupted command's input instead of sending it later ([#16](https://github.com/krystal/sshake/issues/16)) ([9bf1bb4](https://github.com/krystal/sshake/commit/9bf1bb40f4b2bfc401a9691a4bb5cabe0702894c))
* log output and commands as UTF-8 so logging can't fail execute ([#8](https://github.com/krystal/sshake/issues/8)) ([d3b8004](https://github.com/krystal/sshake/commit/d3b8004371f0c5429d91e84b91b67db8ec7c4fbe))
* never send an interrupted command later ([#10](https://github.com/krystal/sshake/issues/10)) ([d68cbb4](https://github.com/krystal/sshake/commit/d68cbb4cfd2cf0bee574b095845e8f17b51e8d53))
* redact all of the secrets that overlap in a value ([#16](https://github.com/krystal/sshake/issues/16)) ([9bf1bb4](https://github.com/krystal/sshake/commit/9bf1bb40f4b2bfc401a9691a4bb5cabe0702894c))
* treat a signal or a missing exit status as a failure ([#4](https://github.com/krystal/sshake/issues/4)) ([d3b227f](https://github.com/krystal/sshake/commit/d3b227fdaac9fb0f63934b1fc5069e00554428e2))

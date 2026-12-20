# Changelog

This file records changes across the whole workspace. Each package also keeps
its own `packages/<name>/CHANGELOG.md` containing the subset that applies to it.

Entries are generated from commit messages by `scripts/update-changelogs.sh`.

## 0.1.0-dev.2

### Bug fixes

- **c2patool_dart**: fall back to file input for OpenSSL 4 ed25519 signing

### Refactoring

- **root**: replace embedded Python with pure bash

### Documentation

- **root**: clarify c2pa as the main workspace package

### Continuous integration

- **root**: add publish workflow
- **root**: only run CI on push

### Style

- **root**: apply dart format

### Chores

- add Dependabot config for pub, npm, and GitHub Actions
- consolidate pub dependabot entries using directories array
- **deps**: bump actions/setup-node from 4 to 7
- **root**: accept Dependabot's deps/deps-dev commit scopes
- **deps**: bump actions/upload-artifact from 4 to 7
- **deps**: bump actions/checkout from 4 to 7
- **deps**: bump actions/cache from 4 to 6
- **deps-dev**: bump @commitlint/cli from 21.2.3 to 21.2.4
- **deps-dev**: bump fast-uri from 3.1.8 to 3.1.9
- **deps-dev**: bump @commitlint/config-conventional
- **c2pa_codec**: switch to upstream brotli
- **deps-dev**: bump @commitlint/cli from 21.2.4 to 21.3.0
- group @commitlint dependabot updates
- **deps-dev**: bump @commitlint/config-conventional

## 0.1.0-dev.1

- Initial pure Dart port of the C2PA SDK, covering reading, validation,
  reporting, building, and signing.
- Added `c2pa_io`, `c2pa_codec`, `c2pa_crypto`, `c2pa_formats`, `c2pa`,
  `c2pa_testkit`, and `c2patool_dart`.
- Added a conformance gate that checks this implementation against the
  `c2patool` binary built from c2pa-rs.
- Licensed under MIT OR Apache-2.0, at the user's option.

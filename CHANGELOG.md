# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](http://keepachangelog.com/en/1.0.0/) and this project
adheres to [Semantic Versioning](http://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Look a secret up by its name (key) instead of its ID. A name that matches several secrets is an
  error; the new `project` option narrows the lookup to one project
- `by` option to force a term to be read as an ID or as a name
- `organization_id` option and `BWS_ORGANIZATION_ID` environment variable. When neither is set the
  organization is read from the token issued for the access token
- `access_token_file` option (and `BWS_ACCESS_TOKEN_FILE`) to read the access token from a file
- `BWS_BASE_URL` environment variable for the `base_url` option
- `access_token_file`, `base_url` and `organization_id` can be set in the `[bitwarden_secrets]`
  section of `ansible.cfg`
- Several terms in one lookup; previously every term after the first was silently ignored
- The client, and the name and project listings, are reused within one Ansible process

## [1.0.1] - 2024-09-17

### Fixed

- Non-default API and Identity URLs being ignored (#45)

- String interpolation error on failure to lookup secret by access token (#33)

### Changed

- Use state file by default (#51)

- Display a deprecation warning if using `bitwarden-sdk==0.1.0` Python package (#53)

## [1.0.0] - 2024-03

### Added

- Ansible lookup plugin for fetching secrets from Bitwarden Secrets Manager.

[Unreleased]: https://github.com/bitwarden/sm-ansible/compare/v1.0.0...HEAD

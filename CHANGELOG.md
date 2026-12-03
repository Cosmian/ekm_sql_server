# Changelog

All notable changes to this project are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). Release tags are `X.Y.Z` (no `v` prefix) and must equal
`version` in `Cargo.toml`; see [Releasing](README.md#releasing).

## [Unreleased]

## [0.2.0] - 2026-12-03

### Added

- SQL Server Extensible Key Management (EKM) provider DLL `cosmian_ekm_sql_server.dll`, exposing the `SqlCrypt*` C ABI
  and backed by the Cosmian KMS.
- Key management through the KMS: create, drop and enumerate keys, look them up by id, thumbprint or name, and export
  public keys; key import returns `NotSupported`, as the Microsoft EKM specification requires.
- RSA 2048/3072/4096 encryption and decryption (key wrapping, used by TDE) and AES 128/192/256 encryption and
  decryption, performed by the KMS.
- Per-login mTLS client certificates for the KMS connection, configured in `C:\ProgramData\Cosmian\EKM\config.toml`
  (see `config.toml.example`).
- Auth Verifier login: a SQL login without a `[[kms.certificates]]` entry signs in with the credential
  `IDENTITY`/`SECRET` against the Auth Verifier configured in `[kms.auth_verifier]` at every session open
  (`scp_err_AuthFailure` when refused); the password is zeroized and never stored.
- Keys are named in the KMS after the provider key name (an RSA public key is named `<name>_pk`).
- Session store with an idle timeout (`max_age_seconds`) and a background stale-session collector
  (`stale_collector_period_seconds`).
- PowerShell operator scripts to prepare the machine, sign and deploy the DLL, and run the integration tests.

### CI

- Build the DLL on Windows, sign it with Azure Trusted Signing, verify the Authenticode signature and upload it to
  package.cosmian.com (`ekm_sql_server/last_build/<branch>/windows/x86_64/`) on `main` and `develop`.
- Publish workflow on `X.Y.Z` tags: checks the tag against `Cargo.toml` and this changelog, uploads the signed DLL to
  package.cosmian.com (`ekm_sql_server/X.Y.Z/windows/x86_64/`) and creates a GitHub Release with the DLL, a
  deployment zip and `SHA256SUMS.txt`.

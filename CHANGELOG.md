# @interop/x25519-key-agreement-key Changelog

## 5.5.0 - 2026-12-14

### Added

- Static `X25519KeyAgreementKey2020.multibaseHeader` (`z6LS`), so a did:key
  driver can register the class with `use({ keyPairClass })`.

### Changed

- `generate({ seed })` uses the 32-byte `seed` as the raw X25519 secret, the
  same as `fromRawSecret()`. The same seed always produces the same key pair.
  The `seed` was ignored before. Do not share the seed with a key of another
  algorithm. Any other length or type throws a `TypeError`.

## 5.4.3 - 2026-10-12

### Changed

- Fix lockfile.

## 5.4.2 - 2026-10-12

### Changed

- Update to latest `@interop/data-integrity-core@8.9.0`.

## 5.4.1 - 2026-09-25

### Changed

- Update to latest `@interop/data-integrity-core@8.8.0`.

## 5.4.0 - 2026-09-09

### Added

- `X25519KeyAgreementKey2020.fromEd25519()` derives a key agreement key from any
  object carrying Ed25519 multibase fields (`controller`, `publicKeyMultibase`,
  `privateKeyMultibase`), including a live `Ed25519VerificationKey` instance.
  `fromEd25519VerificationKey2020()` now delegates to it; the conversion never
  depended on the 2020 serialization.

## 5.3.0 - 2026-09-05

### Changed

- Internal multikey decoding now goes through `decodeMultikey` from
  `@interop/data-integrity-core/multihash` instead of hand-rolled header-byte
  comparison. This closes a gap where a multibase string missing its `z` prefix
  could be silently mis-decoded, and adds a key-length check. The public
  `multibaseDecode`/`multibaseEncode` helpers and the
  `MULTICODEC_X25519_PUB_HEADER`/`MULTICODEC_X25519_PRIV_HEADER` constants are
  unchanged.

## 5.2.2 - 2026-08-18

### Changed

- Update to latest `@interop/data-integrity-core@8.7.1`.

## 5.2.1 - 2026-07-17

### Changed

- Update to latest `@interop/data-integrity-core@8.3.0`.

## 5.2.0 - 2026-07-11

### Added

- Export the multibase framing helpers as public API: `multibaseEncode`,
  `multibaseDecode`, and the `MULTICODEC_X25519_PUB_HEADER` /
  `MULTICODEC_X25519_PRIV_HEADER` multicodec header constants. Consumers can now
  reuse the suite's exact base58btc multibase encoding instead of hand-rolling
  their own.
- `X25519KeyAgreementKey2020.fromRawSecret({ secret })` constructs a key pair
  from a raw 32-byte X25519 secret (validated), deriving the public key and the
  multibase encodings internally. Accepts the usual `controller` / `id` /
  `didKey` options.
- `X25519KeyAgreementKey2020#rawSecret` getter returns the raw 32-byte secret
  decoded from `privateKeyMultibase` (the inverse of `fromRawSecret`); throws on
  a public-key-only instance.

## 5.1.2 - 2026-07-10

### Changed

- Update to latest `@interop/data-integrity-core@8.2.0`.

## 5.1.1 - 2026-06-28

### Changed

- Update to latest `@interop/data-integrity-core@8.1.0`.

## 5.1.0 - 2026-06-14

### Added

- `from()` and `fromFingerprint()` accept an opt-in `didKey` flag. When `true`
  (and no `controller`/`id` is already present), the key's `controller` defaults
  to its own `did:key` form (`did:key:<publicKeyMultibase>`), so the constructor
  derives a self-contained `did:key:<mb>#<mb>` `id`. Off by default, so existing
  behavior is unchanged. This lets consumers (e.g. EDV / minimal-cipher
  recipients) get a fully self-identified key without hand-building the
  `did:key` controller string.
- Multikey interop. `fromMultikey()` constructs an instance from a
  `type: 'Multikey'` verification method, and `from()` now dispatches a
  Multikey-typed document to it (so a recipient whose DID document publishes its
  X25519 keyAgreement key as a Multikey resolves). `toMultikey()` is an opt-in
  serialization to the Multikey form (`type: 'Multikey'`, Multikey context,
  `secretKeyMultibase`). `export()` is unchanged and remains the default
  `X25519KeyAgreementKey2020` serialization. For X25519 both forms share the
  same multicodec headers and the secret is always 32 bytes, so the mapping is a
  field rename with no key-length reconstruction.

## 5.0.0 - 2026-06-13

### Changed

- Update to `@interop/data-integrity-core@8.0.0`.
- **BREAKING**: `export()` is now async.

## 4.0.2 - 2026-06-07

### Added

- Expanded the test suite (statement coverage 78% -- 96%): RFC 7748 X25519 test
  vectors (Section 6.1 Diffie-Hellman and Section 5.2 scalar multiplication) run
  through both the native Node and `@noble/curves` backends, a cross-backend
  agreement check, and error-path coverage for constructor/header validation,
  key conversion, fingerprint, `deriveSecret`, `export`, `signer`, and
  `verifier`. No library behavior change.

### Changed

- Replaced `tweetnacl` with `@noble/curves` for X25519 Diffie-Hellman, key
  generation, and Ed25519-to-X25519 secret-key conversion; removed the
  `tweetnacl` dependency. No public API change.

## 4.0.0-4.0.1 - 2026-06-03

### Changed

- **BREAKING**: Forked to
  [`interop-alliance/x25519-key-agreement-key`](https://github.com/interop-alliance/x25519-key-agreement-key)
  and renamed the published package from
  `@digitalcredentials/x25519-key-agreement-key-2020` to
  `@interop/x25519-key-agreement-key`.
- **BREAKING**: Converted the source to TypeScript and the published package to
  ESM-only (`"type": "module"`). The compiled output now ships type declarations
  (`.d.ts`).
- **BREAKING**: `verifyFingerprint()` now returns an `IVerificationResult`
  (`{ verified: boolean }`) instead of `{ valid: boolean }`, to match
  `@interop/data-integrity-core`.
- **BREAKING**: Replaced the `crypto-ld` `LDKeyPair` base class with
  `AbstractKeyPair` from
  [`@interop/data-integrity-core`](https://www.npmjs.com/package/@interop/data-integrity-core).
  Key agreement keys now expose `signer()`/`verifier()` methods (which throw, as
  key agreement keys cannot sign).
- **BREAKING**: Raised the minimum Node.js version to 24.
- Replaced `@digitalcredentials/base58-universal` with
  [`@scure/base`](https://www.npmjs.com/package/@scure/base) for base58btc
  encoding.
- Replaced `@noble/ed25519` (v1) with
  [`@noble/curves`](https://www.npmjs.com/package/@noble/curves) for the Ed25519
  public key to X25519 conversion, using `ed25519.utils.toMontgomery()`.
  `@noble/ed25519` v2+ removed the Edwards-to-Montgomery conversion this library
  relied on.
- Migrated tooling to the isomorphic-lib-template infrastructure: pnpm, a `tsc`
  build, ESLint flat config, Prettier 3, vitest (Node tests), and Playwright
  (browser tests).

## 3.0.0 - 2022-09-08

### Changed

- Replace internal ed25519 => x25519 conversion implementation such that only
  tweetnacl is used, allowing for `ed2curve` dependency to be removed.

## 2.1.0 - 2022-05-xx

### Changed

- Use `@noble/ed25519` to convert public ed25519 keys to x25519.

## 2.0.0 - 2021-06-19

### Changed

- **BREAKING**: Upgrade to @digitalbazaar/ed25519-verification-key-2020@3 which
  changes the key format to multicodec.

## 1.2.1 - 2021-05-06

### Fixed

- Fix `package.json` browser section alias for `crypto.js` (was causing
  downstream webpack errors).

## 1.2.0 - 2021-04-02

### Added

- Add `includeContext` flag to `export()`.

## 1.1.0 - 2021-04-02

### Added

- Add `revoked` export tests, `SUITE_CONTEXT` class property. (To support
  `CryptoLD`'s new `fromKeyId()` method.)

## 1.0.0 - 2021-03-30

### Added

- Initial commit.

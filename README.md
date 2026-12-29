# atto-tenant-policy.rs

Parse and fingerprint Java tenant execution challenges.

## Scope

The fingerprint covers every encoded binding field including the requested lifetime. It excludes the constant protocol prefix and random nonce. Validate both the request and its authorization before signing. The fingerprint alone grants no authority.

## Verification

Linux and Rust 1.96 were used for the initial tests. This crate has no sibling repository dependencies.

Run `cargo test --locked` from this directory. This is a reference implementation. Production multi-tenant isolation and Spectre protection remain unqualified.

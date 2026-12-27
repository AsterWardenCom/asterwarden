# Contributing to Aster Warden

Thank you for your interest in contributing to **Aster Warden**!

## Getting Started

1. Fork the repository at [https://github.com/AsterWardenCom/asterwarden](https://github.com/AsterWardenCom/asterwarden) and clone your fork.
2. Install workspace dependencies:
   ```bash
   npm install
   ```
3. Run tests before making changes:
   ```bash
   cargo test -p asterwarden-core
   npm --prefix apps/extension run test
   ```

## Guidelines

- **Zero-Knowledge & Compatibility First**: Never send plaintext secrets, master passwords, or telemetry to any external service. Any vault schema extension must remain lossless and readable in standard Bitwarden and Vaultwarden clients.
- **Keep Versions Synchronized**: Run `node scripts/product-version.mjs` to ensure crate and package versions stay aligned across the monorepo.
- **Test Your Changes**:
  - Rust changes: `cargo test --workspace`
  - Extension changes: `npm --prefix apps/extension run test && npm --prefix apps/extension run build`
  - Desktop changes: `npm --prefix apps/desktop run build`
  - Website changes: `npm --prefix apps/website run build`
- **Security Issues**: Please do not open public issues for security vulnerabilities. Follow [SECURITY.md](SECURITY.md) for private disclosure.

## License

By contributing to Aster Warden, you agree that your contributions will be licensed under the **GNU Affero General Public License v3.0 (AGPL-3.0)** as specified in [LICENSE](LICENSE).

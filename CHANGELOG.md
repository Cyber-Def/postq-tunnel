# Changelog

## 1.0.0 (2026-12-08)


### Features

* add AI-ready capabilities, MCP server management, and offline insights analysis ([4d18231](https://github.com/Cyber-Def/postq-tunnel/commit/4d1823166b439b68692897579dd40c65748aae8a))
* Add Docker build and compose configuration, and expand README with architecture, security, and deployment instructions. ([b6ce530](https://github.com/Cyber-Def/postq-tunnel/commit/b6ce530cd927a57167da86ec4e149a644ec8d669))
* Add dummy TLS certificate generation for local development and implement an E2E test script. ([320bd83](https://github.com/Cyber-Def/postq-tunnel/commit/320bd8305e7edca7be2d4d5cbfd9eee459e7321e))
* Add fuzz tests for handshake serialization and deserialization, and integrate them into the CI workflow. ([7f18609](https://github.com/Cyber-Def/postq-tunnel/commit/7f186095ae35ebbf18df2672d71811d11840c1a5))
* add local CI script, pre-push hook, and update go version and dependencies ([7cf1993](https://github.com/Cyber-Def/postq-tunnel/commit/7cf1993e7efe7a52e67f75828991b89f176a8d75))
* Add Prometheus metrics for tunnel activity, I/O, handshakes, and errors, including health and readiness endpoints. ([55af07a](https://github.com/Cyber-Def/postq-tunnel/commit/55af07a5e4d46068679a6db1a2d04a8fd5f6d2f8))
* add release-please automation and update release workflow ([e25aff4](https://github.com/Cyber-Def/postq-tunnel/commit/e25aff45f79fda55a16b1a4ffdd9a490cdd5bdf1))
* Add SECURITY.md and refactor error handling and return value assignments. ([27ec01b](https://github.com/Cyber-Def/postq-tunnel/commit/27ec01bee2b7d73ac37c7f710a9cbf162451a8af))
* add version file and banner printing ([b7796bd](https://github.com/Cyber-Def/postq-tunnel/commit/b7796bd229658d2bd94f70e285b7664472fa5995))
* Implement brute-force protection for Basic Auth middleware by introducing an IP-based failure limiter that blocks repeated failed attempts. ([7065bfa](https://github.com/Cyber-Def/postq-tunnel/commit/7065bfa18374d0fb43f96e1db6853a07bae6efbc))
* Implement graceful shutdown and enhance connection robustness with context propagation and explicit timeouts across agent and server components. ([fd48f2f](https://github.com/Cyber-Def/postq-tunnel/commit/fd48f2f463002a16d698c137cba573b131469332))
* Implement handshake rate limiting and strict subdomain validation for agent connections. ([1e5c671](https://github.com/Cyber-Def/postq-tunnel/commit/1e5c671e80a8e732ae2b7283f6c013cf115acb72))
* integrate release-please and automated multi-architecture release workflow ([290864e](https://github.com/Cyber-Def/postq-tunnel/commit/290864e971dcd2e2f55c4a0a3340460061ff5297))
* Introduce protocol versioning to the handshake and update security documentation regarding crypto-hygiene practices. ([6313eb8](https://github.com/Cyber-Def/postq-tunnel/commit/6313eb8619c7fa6c85f9f6edabe80adbd470ff1f))


### Bug Fixes

* address golangci-lint errcheck and linter configuration issues ([bc484d6](https://github.com/Cyber-Def/postq-tunnel/commit/bc484d61c75ca9c6dea633b9b9b1726972e819eb))
* declare TunnelCount method to resolve CI build failure ([13385ee](https://github.com/Cyber-Def/postq-tunnel/commit/13385eefc84aec7421514a4311a0225000c47120))

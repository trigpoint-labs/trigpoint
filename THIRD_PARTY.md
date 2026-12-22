# Third-party parts in this release

Everything else in this repository is the project's own (LICENSE, LICENSE-docs, NOTICE). These parts are other
people's, copied in under their own licences; each licence text travels with the part, and names its copyright
holders.

| Part | Where | Licence | Licence text |
|---|---|---|---|
| The noble cryptography libraries, bundled (the local page's signing and hashing) | `daemon/web/vendor/noble.js` | MIT | `daemon/web/vendor/LICENSE-noble.txt` |
| QR Code Generator for JavaScript (the local page's pairing code) | `daemon/web/vendor/qrcode.js` | MIT | `daemon/web/vendor/LICENSE-qrcode.txt`, and the file's own header |
| Jost (the local page's text font) | `daemon/web/fonts/jost-*.woff2` | SIL Open Font License 1.1 | `daemon/web/fonts/OFL-Jost.txt` |
| B612 Mono (the local page's figures) | `daemon/web/fonts/b612-mono-*.woff2` | SIL Open Font License 1.1 | `daemon/web/fonts/OFL-B612.txt` |
| GitHub's MCP server's tool snapshots (its `pkg/github/__toolsnaps__`), and the broker's GitHub map made from them | `broker/tests/fixtures/github_tools.json`, `broker/maps/github.json` | MIT | `broker/tests/fixtures/github-mcp-server.LICENSE` |
| Test vectors copied from other projects (WebAuthn libraries, and others) | `disc/tests/vectors/` | each its own | `disc/tests/vectors/README.md` names each source and licence; the texts are in `disc/tests/vectors/LICENSES/` |

GitHub's MCP server program itself isn't in this release: the broker's DEPLOY.md installs it from GitHub, pinned by
its sha256 (`broker/pins/github-mcp-server.json`).

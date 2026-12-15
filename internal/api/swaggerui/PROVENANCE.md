# Provenance of local Swagger UI

Vendored assets for `/docs/`. This file is not served over HTTP; it documents origin, integrity, and license. It is not a signature or an upstream attestation: it only records the downloaded bytes and their hashes.

## Package

- Name: `swagger-ui-dist`
- Version: `5.34.1`
- Package license: Apache-2.0 (`LICENSE` and `NOTICE` included)
- Tarball: <https://registry.npmjs.org/swagger-ui-dist/-/swagger-ui-dist-5.34.1.tgz>
- Registry-published integrity: `sha512-VSr8fXfI93obYaQicLJbLUKGRxDojj/SfRJDDLCioGTUBj4BK/Nj4eE9jCeCAnJxVLi7iS+08PbiZLyrQKBkJQ==`
- `gitHead` published by the registry: `d3296954a6b813898d298815ac3e68daa1cf7408`
- SHA-512 (base64) computed over the downloaded tarball: `VSr8fXfI93obYaQicLJbLUKGRxDojj/SfRJDDLCioGTUBj4BK/Nj4eE9jCeCAnJxVLi7iS+08PbiZLyrQKBkJQ==` (matches the registry integrity)
- SHA-256 (hex) of the downloaded tarball: `8e7286de0230e431fc8a5a75490d28117af3d0c306413b6f9e17f7bb55045fb6`

## Extraction method

Direct download of the pinned tarball with `curl --proto '=https'` and SHA-512 verification against the registry value. Neither `npm install`, `bun install`, nor any package lifecycle script was executed; in particular, `@scarf/scarf`, which is listed as a dependency of the published package, was not executed.

## Vendored assets

All files listed below are byte-identical to those in the tarball. SHA-256 hashes computed after copying them into the repository. This directory's `.gitattributes` marks those files as binary so `core.autocrlf` does not rewrite their line endings on checkout and the hashes remain valid.

| File | Bytes | SHA-256 |
|---|---:|---|
| `LICENSE` | 11358 | `cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30` |
| `NOTICE` | 55 | `0d20d1adef18aee3f40dd258172155521ce702ac445cb5f7b7d60ed32dad2fb2` |
| `index.css` | 202 | `9324807d424565a1639bb29f3754c8d4d45c1009c67674e996e33355f6929ce7` |
| `swagger-ui.css` | 187576 | `c3cfe8248c4b0b89673600fb829924eafbac6de4bc4b2b06f5f5243483074d0a` |
| `swagger-ui-bundle.js` | 1685697 | `36eeb4d5640b9c036b1d0f854499af1cceebbdb260b790a03a18be5e8488fbf5` |
| `swagger-ui-bundle.js.LICENSE.txt` | 4606 | `37eb6e7e59aed57b2c1acf076574b818ea07b74265717e0bd67b59e0baf9abbb` |
| `favicon-32x32.png` | 628 | `3ed612f41e050ca5e7000cad6f1cbe7e7da39f65fca99c02e99e6591056e5837` |

`swagger-ui-bundle.js.LICENSE.txt` contains the notices of the dependencies included in the bundle (MIT/BSD/Apache as applicable). It is kept next to the bundle to comply with those notices.

## Own files (not upstream)

- `index.html`: accessible wrapper, in English, without topbar or standalone preset.
- `swagger-initializer.js`: local configuration, same-origin interceptor, and external loading (no inline scripts).
- `pl-testids.js`: own annotation of stable selectors for automation over the 5.34.1 DOM. It only adds idempotent, coalesced `data-*` attributes; it does not modify the bundle, CSS, CSP, or `persistAuthorization`.
- `PROVENANCE.md`: this manifest.

## Served scope

The HTTP allowlist is explicit: `/docs/` and `/docs/index.html` (HTML), `/docs/index.css`, `/docs/swagger-ui.css`, `/docs/swagger-ui-bundle.js`, `/docs/swagger-initializer.js`, `/docs/pl-testids.js`, `/docs/LICENSE`, `/docs/NOTICE`, `/docs/swagger-ui-bundle.js.LICENSE.txt`, and `/docs/favicon-32x32.png`. Any other route under `/docs/` responds `404` JSON. This manifest and source maps are not served or embedded.

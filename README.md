# Identity Workbench

Paste a JWT or SAML response and see what your identity provider actually sent: decoded claims, expected-value mismatches, time problems, and Microsoft Entra ID hints. Token inspection runs locally in your browser or desktop app.

[![Publish browser app](https://github.com/Jmiller47904/identity-workbench/actions/workflows/pages.yml/badge.svg)](https://github.com/Jmiller47904/identity-workbench/actions/workflows/pages.yml)
[![Build downloadable clients](https://github.com/Jmiller47904/identity-workbench/actions/workflows/desktop.yml/badge.svg)](https://github.com/Jmiller47904/identity-workbench/actions/workflows/desktop.yml)
[![Latest release](https://img.shields.io/github/v/release/Jmiller47904/identity-workbench?sort=semver)](https://github.com/Jmiller47904/identity-workbench/releases/latest)
![Node.js 22.13+](https://img.shields.io/badge/node-%3E%3D22.13-339933)

**[Try it live](https://jmiller47904.github.io/identity-workbench/)** · **[Download (Windows, macOS, Linux, offline HTML)](https://github.com/Jmiller47904/identity-workbench/releases/latest)**

![Identity Workbench inspecting a synthetic JWT: decoded header, claim count, and diagnostics such as "Signature not verified" and "Token has expired"](docs/images/jwt-inspection.png)

> [!IMPORTANT]
> This is an inspection tool, not a token validator. It does not verify signatures, issuer trust, replay protection, or full protocol validity. Decoded claims are untrusted even when expected strings match.

## Features

- **JWT inspection**: decodes raw JWTs (including a `Bearer ` prefix), shows header and claims, and checks `exp`/`nbf`/`iat` against the device clock with no skew allowance. Malformed or overflowing numeric dates are reported as invalid rather than as dates.
- **SAML 2.0 inspection**: accepts raw XML, Base64, and `SAMLResponse` form values. Namespace-aware parsing, strict XML `dateTime` handling, and exact comparisons of audience, issuer, recipient/ACS URL (`Destination`), and `InResponseTo` against values you supply.
- **Entra ID diagnostic clues**: hints for common Microsoft Entra situations, such as a Graph-audience token being sent to your own API or `scp`/`roles`/`idtyp` combinations that need review.
- **OAuth/OIDC error callbacks**: recognizes authorization error redirects and OAuth error JSON, surfaces error codes and correlation fields, and can compare the returned `state` locally. Successful responses containing codes or tokens are rejected.
- **Sanitized diagnostic export**: an explicit JSON download containing only the format, finding severity/titles, and claim names. Raw input and decoded values are never included.
- **Microsoft Graph request builder (offline)**: templates for `GET /me`, `GET /users/{id}` (basic properties), `GET /users/{id}/manager`, a bounded first-page `GET /users`, and a `department`/`jobTitle` profile update (including B2B `#EXT#` UPNs). Shows required permissions and impact, and exports JSON, PowerShell, or cURL for you to review and run yourself. Also available as a dependency-free Node.js CLI.
- **Graph response explainer**: paste a status code, `Retry-After`, and response body for general guidance on errors, throttling (429), and paging.
- **Non-human identity (NHI) scanner**: analyzes a normalized JSON inventory snapshot from Azure / Entra ID, AWS, Google Cloud, or Okta for ownership, permissions, credential metadata, trust, and activity signals. It does not connect to any provider. See the [snapshot format guide](docs/NHI_SCANNER.md).
- **Entra attribute/claim reference**: a searchable reference of 12 curated entries (common Graph user properties, related token claims, and extension attributes), each linked to Microsoft Learn.

### Availability

| Capability | Status |
| --- | --- |
| Local JWT/SAML inspection and Entra diagnostic clues | Available in browser and desktop UI |
| OAuth/OIDC authorization-error diagnosis | Available in browser and desktop UI |
| Explicit sanitized diagnostic export | Available in browser and desktop UI (default branch; not in v0.2.0 downloads) |
| Graph request builder and response explainer | Available in browser and desktop UI, and as a Node.js CLI |
| NHI snapshot scanner | Available in browser and desktop UI (local snapshots only) |
| Entra attribute/claim reference | Available in browser and desktop UI |
| Authenticated Graph execution and tenant response diagnostics | Planned |
| Provider-native NHI connectors | Planned |

## Which version should I use?

| Option | What you get |
| --- | --- |
| [Hosted site](https://jmiller47904.github.io/identity-workbench/) | Built from `main` on every merge, so it has the newest features. Runs entirely in your browser. |
| [v0.2.0 release](https://github.com/Jmiller47904/identity-workbench/releases/tag/v0.2.0) | Windows Setup and Portable `.exe`, macOS DMG (x64 and arm64), Linux AppImage, and a standalone offline HTML file. Published September 5, 2026. |
| Source checkout | Everything on `main`. Build the offline HTML or desktop app yourself (see [Development](#development)). |

The v0.2.0 downloads predate the Graph builder in the UI, the OAuth/OIDC error view, diagnostic export, the NHI scanner, the Entra reference, and the November 2026 security hardening. The package version on `main` is 0.3.0, but no v0.3.0 release has been published yet.

## Quickstart

**Browser:** open the [hosted site](https://jmiller47904.github.io/identity-workbench/), click a synthetic example (JWT, SAML, or OIDC error), and press **Inspect token**. Optionally expand **Expected configuration** to compare audience, issuer, ACS URL, request ID, or state.

**Offline:** download the offline HTML file from the [Releases page](https://github.com/Jmiller47904/identity-workbench/releases/latest) and open it in a modern browser. No installation or network connection is needed.

**Desktop:** download the installer for your platform from the [release](https://github.com/Jmiller47904/identity-workbench/releases/latest). Builds are unsigned, so Windows SmartScreen and macOS Gatekeeper will warn; macOS builds are not notarized. Verify downloads first (see [Verifying downloads](#verifying-downloads)).

**Graph CLI:**

```bash
echo '{"template":"update-user-profile","userId":"demo@example.com","body":{"department":"Identity","jobTitle":"Analyst"}}' > request.json
node scripts/graph-request.cjs request.json            # request, permissions, impact preview
node scripts/graph-request.cjs request.json powershell # or: curl
```

The CLI and UI never execute requests or accept credentials. Output may include the profile data you supplied, so save it only intentionally.

## Privacy and security

- Input stays in page memory. No analytics, no uploads, no token history, no browser storage. The Content Security Policy blocks network connections from the inspection UI.
- **Desktop auto-update (coming in v0.3.0):** starting with v0.3.0, the desktop app is planned to check GitHub Releases for updates at launch. That is a network request to GitHub; it never includes token data. To opt out, set the environment variable `IDENTITY_WORKBENCH_DISABLE_UPDATES=1`. The v0.2.0 desktop app, the hosted site, and the offline HTML file do not check for updates.
- Clearing the input or closing the window clears input, expected values, and results. Editing input after inspection hides stale results until you inspect again.
- Exports happen only when you click the download button. Your OS or browser may still keep download history, crash dumps, or clipboard contents.
- The desktop app bundles the interface locally and does not load the hosted site. Electron runs with sandboxing, context isolation, no Node in the renderer, no preload/IPC bridge, an in-memory session, denied permissions, and a local asset allowlist. Packaged builds disable the `RunAsNode`, `NODE_OPTIONS`, and inspector fuses and enforce asar integrity.
- **Desktop documentation links (source fix, PR #50):** bundled Microsoft Learn links in the Graph workbench and Entra reference open in your system browser. Only exact allowlisted URLs are permitted; lookalike hosts, unlisted paths, and extra query parameters remain blocked. No pasted token or response data is appended. Renderer networking stays blocked, and inspection remains local and ephemeral. This fix is not included in published v0.2.0 clients.
- PowerShell exports escape the Unicode single-quote characters PowerShell treats as delimiters.
- Use synthetic data only in examples, issues, and logs. Never paste production tokens into shared material. Review exported JSON before sharing, since custom claim names may be sensitive.

## Scope and limits

- Encrypted JWE and encrypted SAML, and responses with multiple assertions, are rejected.
- SAML checks are namespace-aware but do not implement full schema or profile validation. Multiple `SubjectConfirmation` elements are treated as alternatives: at least one recipient must match, and time failures are reported per alternative.
- `Destination` is optional in SAML Core, so its absence is reported as unavailable rather than a failure ([OASIS SAML 2.0 Core](https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf)).
- Provider error descriptions are shown as untrusted text and never used as a programmatic key. The state comparison is an exact string check, not CSRF protection.
- The Graph user-list template caps page size at 100 and never follows `@odata.nextLink`.
- NHI timestamps must be ISO 8601 with seconds and an explicit `Z` or numeric offset (up to ±14:00). Findings reflect only the evidence you supply; they are not proof of inactivity or complete discovery.

Relevant references: [Entra access token claims](https://learn.microsoft.com/en-us/entra/identity-platform/access-token-claims-reference), [claims validation](https://learn.microsoft.com/en-us/entra/identity-platform/claims-validation), [auth code flow errors](https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-auth-code-flow), [Entra error codes](https://learn.microsoft.com/en-us/entra/identity-platform/reference-error-codes), [Graph permissions reference](https://learn.microsoft.com/en-us/graph/permissions-reference).

## Development

Requires Node.js 22.13 or newer.

```bash
npm ci
npm test
npm run build:web     # static site and standalone HTML in web-release/
npm run desktop       # launch the Electron client
```

Packaging: `npm run build:windows` (on Windows), `npm run desktop:dist -- --mac` (on a Mac), `npm run desktop:dist -- --linux` (on Linux). Output goes to `release/`.

Dependencies are pinned with a committed lockfile. Workflow actions are pinned to commit SHAs, and Dependabot proposes weekly npm and Actions updates.

### Releases and Pages

- **Publish browser app** tests the browser/offline build on pull requests and deploys `web-release/` to GitHub Pages on pushes to `main` or manual runs.
- **Build downloadable clients** packages Windows, macOS, and Linux on pull requests and pushes. Only a pushed `vX.Y.Z` tag that matches `package.json` publishes a GitHub Release, with `SHA256SUMS.txt` and a build-provenance attestation. Existing releases are never overwritten.
- To release: bump the version in `package.json` and the lockfile, merge to `main`, then `git tag vX.Y.Z && git push origin vX.Y.Z`.

### Verifying downloads

Compare the file with `SHA256SUMS.txt` from the release, or run:

```bash
gh attestation verify <file> --repo Jmiller47904/identity-workbench
```

Releases published by the current workflow include checksums and attestations; v0.2.0 predates that workflow. v0.2.0 has no auto-updater; auto-update via GitHub Releases is planned for v0.3.0 (see [Privacy and security](#privacy-and-security) for the opt-out).

## Contributing

Issues and pull requests are welcome. Please:

- Run `npm test` before opening a PR.
- Use synthetic tokens and identities only; never include real tokens, tenant IDs, or credentials in tests, issues, or logs.
- Keep the local-only design: no network calls, storage, or telemetry for inspected data.

Pull request history is the changelog for now; see [closed PRs](https://github.com/Jmiller47904/identity-workbench/pulls?q=is%3Apr+is%3Aclosed).

## License

No license file has been added yet, and `package.json` lists `UNLICENSED`. Until a license is chosen, all rights are reserved by the author.

## January 1, 2027 preview: local Graph checks

Proposed in [PR #58](https://github.com/Jmiller47904/identity-workbench/pull/58); not merged to the default branch or available in published
clients. Run `node scripts/graph-request.cjs request.json check` after the normal
Node.js setup above. The existing request JSON examples work unchanged.
Exit 0 means the supported local template checks passed; exit 1 means invalid
input. Output contains template, method, permission guidance and documentation,
but excludes supplied identifiers, URLs and body values. Ordinary JSON,
PowerShell and cURL exports still contain supplied data.

No authentication or Graph permissions are needed to run this local check.
It sends no request, stores no credentials and does not validate tenant state,
consent, signatures, trust, or arbitrary Graph schemas. The existing documented
permissions apply only if an exported request is deliberately executed elsewhere.
The update-user reference was checked against Microsoft Learn on January 1, 2027:
https://learn.microsoft.com/en-us/graph/api/user-update?view=graph-rest-1.0
Existing template verification dates are preserved; no new API schema is added.
Browser/offline and desktop behavior and build commands are unchanged; this is
an additional Node.js CLI mode, not a connected testing mode.

Ranked roadmap: (1) local check output (this PR, high value/low effort/low risk),
(2) discoverable CLI template catalog (medium value/low effort/low risk),
(3) explicit authenticated Graph testing (high value/high effort/high credential
and mutation risk; still planned).

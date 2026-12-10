# Releasing Identity Workbench

Releases are built and published by `.github/workflows/desktop.yml`. The same workflow builds
the desktop clients on every push and pull request (as downloadable workflow artifacts), and only
publishes a GitHub Release when a `v*` version tag is pushed.

## Cutting a release

1. Bump `version` in `package.json` (and `package-lock.json`, e.g. `npm version 0.3.0 --no-git-tag-version`) and merge to `main`.
2. Tag the merge commit with the matching version and push the tag:

   ```sh
   git tag v0.3.0
   git push origin v0.3.0
   ```

3. The workflow then:
   - runs the test suite and builds installers on Windows, macOS and Linux runners with electron-builder;
   - builds the self-contained offline HTML client;
   - fails if the tag does not match `package.json`'s version or if any auto-update metadata file is missing;
   - writes `SHA256SUMS.txt`, attests build provenance, and creates the GitHub Release with generated notes.

   If a release for the tag already exists, the job leaves it untouched.

### Release assets

| Platform | Files |
| --- | --- |
| Windows | `Identity-Workbench-<version>-Windows-Setup.exe` (NSIS installer, auto-updates), `Identity-Workbench-<version>-Windows-Portable.exe` (no auto-update), `latest.yml`, `*.blockmap` |
| macOS | `Identity-Workbench-<version>-macOS-<arch>.dmg` (installer), `Identity-Workbench-<version>-macOS-<arch>.zip` (used by the updater), `latest-mac.yml`, `*.blockmap` |
| Linux | `Identity-Workbench-<version>-Linux-x86_64.AppImage`, `latest-linux.yml` |
| Any | `Identity-Workbench-Offline.html`, `SHA256SUMS.txt` |

The `latest*.yml` and `.blockmap` files must stay attached to the release: installed apps read them
to discover and verify updates.

## Auto-update

Packaged desktop builds use [`electron-updater`](https://www.electron.build/auto-update) with the
GitHub provider configured in `package.json` (`build.publish`). On launch, and from
Help > Check for Updates…, the app asks this repository's GitHub Releases for a newer non-prerelease
version, downloads it in the background, and offers to restart; otherwise it installs on quit.

- Update traffic happens in the Electron main process on its own session. The renderer's
  request policy (only bundled files may load; everything else is blocked) is unchanged, and
  token data never leaves the machine.
- Updates are skipped for unpackaged runs (`npm run desktop`), the Windows portable build, and
  Linux runs that are not an AppImage.
- Users can turn updates off entirely by setting the environment variable
  `IDENTITY_WORKBENCH_DISABLE_UPDATES=1`.
- macOS only applies updates to signed apps (a Squirrel.Mac requirement). Unsigned macOS
  builds will log an update error and users should download new versions manually.
- Windows and Linux updates work without code signing, though unsigned Windows installers
  trigger SmartScreen warnings.

## Code signing (optional)

Signing is skipped gracefully when secrets are absent; the workflow logs a notice and builds
unsigned artifacts. Signing secrets are only passed to builds triggered by `v*` tags, never to
branch or pull request builds. Add them under Settings > Secrets and variables > Actions.

### macOS

| Secret | Value |
| --- | --- |
| `MAC_CSC_LINK` | Base64-encoded `.p12` export of a "Developer ID Application" certificate and private key (`base64 -i cert.p12`). |
| `MAC_CSC_KEY_PASSWORD` | Password for that `.p12` file. |
| `APPLE_ID` | Apple ID email used for notarization. |
| `APPLE_APP_SPECIFIC_PASSWORD` | App-specific password for that Apple ID (appleid.apple.com > Sign-In and Security). |
| `APPLE_TEAM_ID` | 10-character Apple Developer Team ID. |

Notarization runs only when all three `APPLE_*` secrets are present and signing is enabled.
Requires a paid Apple Developer Program membership.

### Windows

| Secret | Value |
| --- | --- |
| `WIN_CSC_LINK` | Base64-encoded `.pfx`/`.p12` Authenticode code-signing certificate. |
| `WIN_CSC_KEY_PASSWORD` | Password for that certificate file. |

When `WIN_CSC_LINK` is set, the build also enables `win.signAndEditExecutable`, so the executable
metadata and signature are applied. Note that many certificate authorities now issue code-signing
certificates only on hardware tokens or cloud HSMs, which cannot be exported as a `.pfx`. In that
case, use a cloud signing service such as Azure Trusted Signing with electron-builder's
`win.azureSignOptions` and the corresponding `AZURE_*` credentials instead of these two secrets.

### Linux

AppImages are not signed. Integrity is covered by `SHA256SUMS.txt`, the sha512 hashes in
`latest-linux.yml`, and the build provenance attestation
(`gh attestation verify <file> --repo Jmiller47904/identity-workbench`).

## Building locally

```sh
npm ci
npm test
npm run desktop:dist -- --linux --x64   # or --win --x64, or --mac --arm64 --x64
```

Local builds use `--publish never` and write to `release/`. They never upload anything.

# In-App Updater for Violet Agent (macOS, Sparkle 2)

Violet Agent for macOS uses a pinned **Sparkle 2.10.1** (`Sparkle.framework`) integration with a custom SwiftUI `SPUUserDriver` (`AppUpdater.swift`, `UpdaterPolicy.swift`, `UpdateView.swift`).

## Product behavior

- **Automatic checks default to ON** (`UserDefaults` key `automaticUpdateChecks`, default `true`), running once at app launch, daily (every 24 hours) while open in the background, and whenever you switch back to Violet Agent (with a 5-second debounce).
- **No startup pop-up.** Background checks use Sparkle's silent `checkForUpdateInformation()` probe and never display dialogs or permission prompts.
- **Persistent Settings toggle.** Users can turn automatic checks off or on in **Settings → Updates** (and macOS Settings), or click **Check now**.
- **Small sidebar indicator.** When a newer compatible signed build is available, a compact **Update available** item appears at the foot of the left sidebar.
- **One-click install & automatic relaunch.** Clicking **Update available** opens a small Violet-styled update sheet showing download/verification progress and a retryable error state. As soon as Sparkle verifies the signed feed and archive signature, Violet Agent installs the update and automatically restarts and reopens with the new version.

## Security & fail-closed invariants

Both `UpdaterPolicy.validateConfiguration` (at runtime) and `companion/mac/scripts/sparkle_framework.py verify` (at build/release time) enforce:

- `Sparkle.framework` is staged from the official `Sparkle-2.10.1.tar.xz` pinned by SHA-256 in `companion/mac/scripts/sparkle.lock.json`, thinned to `arm64`, with `XPCServices` stripped (Violet Agent is not sandboxed) and `LICENSE-Sparkle.txt` shipped in `Contents/Resources/`.
- `Info.plist` must specify:
  - `SUFeedURL = https://downloads.tellviolet.com/mac/appcast.xml`
  - `SUPublicEDKey` = 32-byte base64 Ed25519 public key (Violet-specific key, separate from Lastbook)
  - `SURequireSignedFeed = true`
  - `SUVerifyUpdateBeforeExtraction = true`
  - `SUSignedFeedFailureExpirationInterval = 0` (never fall back to unsigned feeds)
  - `SUEnableAutomaticChecks = false`, `SUAllowsAutomaticUpdates = false`, `SUAutomaticallyUpdate = false`, `SUEnableSystemProfiling = false`, `SUShowReleaseNotes = false` (Sparkle's own scheduler/prompts stay off; `AppUpdater` owns silent launch + periodic probes)
  - No `SUEnableInstallerLauncherService`, `SUEnableDownloaderService`, `SUScheduledCheckInterval`, or `VioletAllowStagingFeed` in release builds.
- `SPUUpdaterDelegate` rejects `.pkg` installers, informational-only items, remote release notes, system profile parameters, background pop-up checks, and any enclosure URL outside `https://downloads.tellviolet.com/mac/...`.

## Release setup & publishing workflow

1. **Generate the Violet-specific Sparkle EdDSA key (once on the release Mac):**
   ```sh
   /usr/bin/python3 companion/mac/scripts/sparkle_framework.py stage build/sparkle --fetch --tools
   build/sparkle/bin/generate_keys --account violet-agent-release
   ```
   The private key stays in the release Mac's login Keychain (`violet-agent-release`). Record only the printed base64 public key for `SUPublicEDKey`.

2. **Embed Sparkle & configure release `Info.plist` before Developer ID signing/notarization:**
   ```sh
   /usr/bin/python3 companion/mac/scripts/sparkle_framework.py embed \
     "build/release-mac/Violet Agent.app" \
     --public-ed-key "<BASE64_PUBLIC_ED_KEY>" \
     --sign-identity "6E1739CEBD219E54CDA4421ABE2496ADBBA3A4FF" \
     --entitlements companion/mac/VioletAgent/VioletAgent.entitlements
   ```
   Inside-out Developer ID signing order (already built into `sign_and_notarize_macos.py` and `sparkle_framework.py`):
   `Sparkle.framework/Versions/Current/Autoupdate` → `Updater.app` → `Sparkle.framework` → `Violet Agent.app` last (all with `--options runtime --timestamp`, never `--deep`).

3. **Verify the signed bundle:**
   ```sh
   /usr/bin/python3 companion/mac/scripts/sparkle_framework.py verify "build/release-mac/Violet Agent.app"
   ```

4. **Generate and sign `appcast.xml` from the notarized UDZO `.dmg` + `release-metadata.json`:**
   ```sh
   /usr/bin/python3 companion/mac/scripts/generate_appcast.py \
     --artifact "Violet-Agent-<version>-macos-arm64.dmg" \
     --metadata release-metadata.json \
     --output appcast.xml \
     --sign-update build/sparkle/bin/sign_update \
     --account violet-agent-release
   ```
   Upload `appcast.xml` to Cloudflare R2 bucket `violet-downloads` at key `mac/appcast.xml` (`Content-Type: application/xml; charset=utf-8`, short `Cache-Control`, served at `https://downloads.tellviolet.com/mac/appcast.xml`) alongside `mac/Violet-Agent-<version>-macos-arm64.dmg`.

## Beta releases

In **Settings → Updates → Release channel**, Stable is the default. Beta adds early builds to the stable updates offered by Sparkle. Switching back clears pending offers and waits for a newer stable build. It does not downgrade the installed app. The picker first needs to ship in a stable release, or testers can install a signed build containing it directly and select Beta.

Use increasing numeric CFBundleVersion values across both channels. Sign and notarize the app and DMG as usual. For beta, replace step 4 with these commands from the repository root, using the release Mac's existing R2 environment and release signing account.

```sh
python3 companion/mac/scripts/generate_appcast.py \
  --channel beta --artifact "$DMG" --metadata release-metadata.json \
  --output beta-item.xml --sign-update build/sparkle/bin/sign_update
python3 companion/mac/scripts/publish_r2.py \
  --dmg "$DMG" --metadata release-metadata.json --appcast beta-item.xml \
  --sign-update build/sparkle/bin/sign_update --verify-public-http --confirm-live-r2
```

Never upload `beta-item.xml` directly. The publisher verifies the current signed feed, keeps its stable item, replaces the beta item, signs the combined feed and conditionally writes it using the original ETag. If another release changed the feed, check the new build numbers before retrying. Beta artifacts live under `mac/beta/<build>/` and the beta manifest at `mac/beta/latest.json`. The stable download and `mac/latest.json` stay unchanged. Use `--dry-run` on the publisher to check local inputs without accessing R2.

The next stable release should have a higher build number than all published betas. Its ordinary stable-only feed ends the beta cycle. Testers remain opted in for the next beta.

## Verification & tests

```sh
# 1. Swift policy/config unit tests
swiftc -parse-as-library companion/mac/VioletAgent/UpdaterPolicy.swift companion/mac/Tests/AppUpdaterHost.swift -o /tmp/AppUpdaterHost && /tmp/AppUpdaterHost

# 2. Python packaging & appcast signing tests
/usr/bin/python3 companion/mac/scripts/test_sparkle_scripts.py -v

# 3. End-to-end signed staging update test (up-to-date, checks disabled, bad feed & archive signatures, failed download, successful signed DMG install & relaunch)
/usr/bin/python3 companion/mac/scripts/test_staging_update.py
```

## Mac What's new

The public release build paths `scripts/build_release_app.sh` and
`tools/release_pipeline.py` prepare Mac notes automatically during assembly,
before signing. They require a clean checkout, record the source commit before
compilation, and refuse changes during the build. `VioletSourceCommit` binds the
compiled app to that source. Signing checks the stamp and bundled notes again.
Dev builds and Dev Preview assembly use no model or network for notes.

The Mac baseline is independent of OS tags. The checked receipt in
`companion/mac/releases/public-baseline.json` contains the previous public Mac
release metadata and its evidence URL. Default preparation and signing compare
its version, build and source commit with the live public Mac manifest. Refresh
this receipt from the verified public manifest after every public release. Its
source must be an ancestor of the current source and its version/build must be
older. A verified baseline permits gaps in build numbers.

On the release machine, the existing `codex exec --sandbox read-only` flow
selects up to three newly reachable Mac features, corresponding Studio pictures,
short titles and single sentences. A second model invocation challenges each
claim against shipping code, exact UI labels, packaging and the public baseline.
If the checked copy fails validation, the checker gets one more pass with the
validation errors. No text is silently truncated. The complete Mac commit history in that range is supplied. Claude is the fallback
if Codex is missing, fails, times out, or produces invalid notes. Each invocation
has a ten minute timeout. Oversized history stops with an explicit error so a
reviewer can provide notes with a verified range rather than silently truncate it.

Finished JSON is cached under `build/mac-whats-new/<version>-<build>-<SHA>.json`
and bundled as `Contents/Resources/whats-new.json` with the existing Studio PNGs.
The schema includes version, build, date, exact source commit and verified public
baseline. Zero features is a valid, explicit result. The app reads these resources
offline. No AI or network is needed on a customer's Mac.

For editorial review, inspect the cached JSON and compare the claims with the
actual source and baseline. Set `VIOLET_MAC_WHATS_NEW_NOTES` to the absolute path
of the reviewed JSON to override generation. The override must retain the exact
release version, build, source commit and baseline provenance. Invalid, missing,
stale or mismatched overrides fail preparation. Source changes require fresh
notes. Never copy a draft from another source commit and relabel it as reviewed.

To prepare with a previously verified public receipt while offline, set
`VIOLET_MAC_WHATS_NEW_BASELINE` to its absolute path. This explicitly selects that
verified baseline and skips the live manifest lookup. Confirm its evidence and
publication before using it. The same setting must be present during signing.

If the CLI default model is unavailable to the signed-in account, set
`VIOLET_MAC_WHATS_NEW_CODEX_MODEL` to a supported model for this release command.
This only affects the two Mac notes passes. It leaves global CLI settings alone.
If provider access is unavailable, recover the release machine's Codex/Claude
login or supply a reviewed override. Preparation stops visibly and does not
silently ship missing notes. Empty notes ship an explicit empty feature list.
A malformed bundle, absent illustration, stale version/build, dirty source, or
changed public baseline stops signing. To diagnose an assembled bundle offline,
run `python3 companion/mac/scripts/mac_whats_new.py validate --app /path/to/App.app`.
This command validates bundle contents without approving source provenance for
signing. The signer performs that additional check.

# macOS release signing

macOS releases ship `entra` inside an app bundle, `Entra.app`, signed with
Developer ID, a stable identifier, the hardened runtime and an Apple
timestamp. Signing fails closed when credentials are missing or the signature
does not match the configured team, identity and entitlements.

## Why a bundle

A keychain item that the keychain releases only after Touch ID must live in
the data protection keychain. Its access groups come from code-signing
entitlements, which a provisioning profile must authorise, and a bare
executable has nowhere to carry a profile. The macOS archives therefore
contain:

```
Entra.app/
  Contents/
    Info.plist
    MacOS/entra
    embedded.provisionprofile
    _CodeSignature/CodeResources
bin/entra -> ../Entra.app/Contents/MacOS/entra
```

`bin/entra` is a relative symbolic link. Moving it away from `Entra.app`
breaks it, so a package manager must install the bundle and link to it. The
Linux and Windows archives are unchanged.

The bundle identifier is the signing identifier, `com.aberoham.entra`. The
entitlements are `com.apple.application-identifier` and
`com.apple.developer.team-identifier`, built from `APPLE_TEAM_ID` at signing
time, and `keychain-access-groups` with the one group
`<team-id>.com.aberoham.entra`. `src/protected.rs` names the same group.

The `release` GitHub environment holds `MACOS_CERTIFICATE_P12_BASE64` (the
base64-encoded, password-protected Public-Key Cryptography Standards #12
(PKCS #12) certificate/private-key bundle)
and `MACOS_CERTIFICATE_PASSWORD`. Its variables are `MACOS_SIGNING_IDENTITY`
(the certificate Secure Hash Algorithm 1 (SHA-1) fingerprint) and `APPLE_TEAM_ID`. Restrict this
environment to the release tags accepted by the workflow. Require approval
by `aberoham`, allow self-review, and disable administrator bypass. Protect
`v*` tags with an admin-only creation/update/deletion ruleset. These live
settings must be applied before the workflow is enabled. The job actor guard
is defense in depth; it cannot replace these server-side controls. Review
the tagged workflow and signing script before approving a deployment.

The signing helper imports into a temporary keychain under `RUNNER_TEMP`,
adds Apple's public G2 intermediate, and restores the original keychain search
list during unconditional cleanup. It does not change certificate trust or
import credentials into the login keychain. The public intermediate is from
https://www.apple.com/certificateauthority/DeveloperIDG2CA.cer.

Both macOS builds are compiled and signed on the maintainer's own runner, an
Apple silicon Mac that gives each job a clean virtual machine and deletes it
afterwards. The repository variable `MAC_RUNNER` holds its label. It runs the
Intel build through Rosetta. When the variable is unset, the jobs use GitHub's
Intel image, which cannot run the Apple silicon build. The `run-apple-silicon`
job runs the signed Apple silicon
archive on arm64, and the release does not wait for it. When that job never
started, run it again, or run the published binary on an Apple silicon Mac
before announcing the release.

## Provisioning profile

The maintainer creates the profile once, in the Certificates, Identifiers and
Profiles section of the Apple developer portal. It needs an Apple Developer
Program membership and an existing Developer ID Application certificate, the
one the release already signs with.

1. Register an explicit App ID (not a wildcard) whose bundle identifier is the
   signing identifier, `com.aberoham.entra`.
2. Create a Developer ID provisioning profile for that App ID, and select the
   Developer ID Application certificate whose SHA-1 fingerprint is
   `MACOS_SIGNING_IDENTITY`. Download the `.provisionprofile` file.
3. Check what it authorises before storing it:
   `security cms -D -i <file>.provisionprofile | plutil -p -`. The
   `Entitlements` must include `keychain-access-groups`, as the exact group
   or a `<team-id>.*` pattern; the signing helper accepts either.
4. Store it as a `release` environment secret:
   `base64 -i <file>.provisionprofile | gh secret set MACOS_PROVISIONING_PROFILE_BASE64 --env release`.
   This is a matter of storage, not secrecy: every bundle contains the
   profile.

Repeat steps 2 to 4 when the profile nears its expiry or the signing
certificate is replaced; the profile names the certificate it was made for.
A Developer ID provisioning profile does authorise `keychain-access-groups`:
in the step 1 check recorded on issue #31, a locally signed bundle passed the
signing helper's profile check and the keychain accepted the access group.

The signing helper decodes the profile with `security cms -D` and refuses to
sign unless the profile belongs to `APPLE_TEAM_ID`, provisions all devices,
includes the signing certificate (by SHA-1 fingerprint), authorises the
application identifier, the team identifier and the access group, and does not expire within 30 days. After signing it compares the
signature's entitlements with the requested ones exactly. Renew the profile
before it expires; macOS refuses to launch a bundle whose profile has expired.

## Local builds signed with your own certificate

`contrib/resign.sh` signs a source build with a self-signed certificate from
your login keychain, so that a keychain "Always Allow" grant outlasts a
rebuild. That convenience is weaker than a Developer ID release signature,
and it is worth knowing how.

This concerns the everyday sign-in. A local build cannot reach the audit
sign-in, which stays behind Touch ID.

The grant has a limit, seen on macOS 27.3. A keychain item has an access
list, which "Always Allow" extends to the certificate and identifier, and a
partition list, which names an Apple team ID or one exact binary. A
self-signed certificate carries no team ID, so each new build is a new
partition, and its first read of the stored sign-in asks for the login
keychain password once more. The certificate still removes the access-list
prompt, so a rebuild costs one prompt and not two. Only a certificate with a
team ID, such as an Apple Development certificate for your own team, lets a
grant outlast a rebuild completely.

After "Always Allow", macOS releases the stored token to any program that is
signed with the same certificate and carries the same identifier
(`io.github.aberoham.entra-cli` unless `ENTRA_BUNDLE_ID` says otherwise). It
no longer checks which binary is asking. The grant is therefore as strong as
the certificate's private key:

- When `codesign` first uses the key, macOS asks whether to allow it. Choose
  **Allow**, not **Always Allow**. With **Always Allow**, any program running
  as you can have `codesign` sign another binary with that certificate and
  identifier, and that binary then reads the token without a prompt. With
  **Allow**, each signing asks again.
- Prefer a certificate used for this tool only, named `entra-cli-signer`, and
  keep it in the login keychain, which locks when you log out. Without one,
  the script uses `teams-cli-signer`, the sibling Teams tool's certificate, if
  it finds it.
- If something else may have used the key, make a certificate with a new name,
  sign the build again with `SIGN_IDENTITY` set to that name, and delete the
  old certificate in Keychain Access. Then run `entra auth logout <email>` and
  `entra auth login`, with the options you used before such as `--directory`,
  for each account that `entra auth list` shows. That replaces the keychain
  items whose grants name the old certificate. A token that was already read survives a
  logout, so also have the account's sessions revoked in Microsoft Entra.

A build left ad-hoc signed has none of this exposure: its grant names that
exact binary, which is why macOS asks again after every rebuild. Release
binaries are signed with a Developer ID key that is not on your machine.

## Signing your own build

Someone who maintains their own fork can publish signed bundles under their
own Apple team. Besides the secrets and variables above, and the portal steps
with their own bundle identifier, four places name this project's identity
and must change together:

- `com.aberoham.entra`, the signing identifier, in the sign step of
  `.github/workflows/release.yml`.
- `APPLICATION_IDENTIFIER` in `src/protected.rs`, which is
  `<team-id>.<bundle-id>` and is also the keychain access group.
- The `if:` guard on the `sign-macos` job, which names this repository's
  owner and the one account allowed to trigger signing.
- The release team identifier that `contrib/resign.sh` refuses to re-sign.

A bundle signed by another team cannot read keychain items that this
project's releases created, and the reverse also holds. Each signed build
keeps its own sign-ins.

## Notarization

The signing job also notarizes each bundle with the team API key. `APPLE_NOTARY_KEY_P8_BASE64` is a `release` environment secret; `APPLE_NOTARY_KEY_ID` and `APPLE_NOTARY_ISSUER_ID` are variables. The key reaches only the sign step, and is decoded into a private temporary directory for one submission. The job fails unless Apple returns `Accepted`. The helper submits a `ditto` zip of the bundle, then staples the ticket to the bundle itself, so Gatekeeper can check it offline. The workflow unpacks and repacks the archive in separate steps, so only the helper has the profile and the notary key in its environment. Last, the helper makes every file in the bundle readable by all users, because it runs under a private umask.

After signing, a separate job unpacks each macOS archive to be published, checks the signature, the entitlements, the stapled ticket and Gatekeeper's assessment, and runs `bin/entra version` through the link. On GitHub's Intel image, used when `MAC_RUNNER` is unset, it cannot run the Apple silicon archive. `run-apple-silicon`, which the release does not wait for, runs the Apple silicon archive. Neither job can show that the keychain honours the profile.

## Verification builds

A tag whose version has a hyphen before any `+` build metadata, such as `v0.7.0-rc.1`, is published as a pre-release and built with the `keychain-selftest` cargo feature. It adds `entra auth keychain-selftest`, which adds, reads, updates and deletes one fixed Touch ID protected item, reports each step and how long it took, and never prints the item's value. It runs those operations through the same keychain store that holds the audit sign-in, so it also checks whether Touch ID is available, whether the prompt shows the store's reason text, and whether the in-place update, which reuses the read's authentication context, raises a prompt of its own. `--keep` leaves the item in place and `--read-only` only reads it, so a second build can be tested against an item the release created. The build job fails a stable build whose binary accepts the subcommand or, for the cross-compiled Apple silicon binary, contains its name.

Run it on a Mac with Touch ID from the unpacked pre-release archive, through `bin/entra`. It writes a report for a person and refuses `--json`, `--plain` and `--no-input`. With `--read-only` the entitlements line is information only, and the exit status is the read's.

A source build has the subcommand only when built with `cargo build --release --features keychain-selftest`. It has no entitlements, so the full self-test stops after reporting that. `--read-only` should fail with the status macOS returns; on the maintainer's Mac that was `OSStatus -34018`, a required entitlement is missing.

Signing runs after compilation and before release checksums are generated.
Keep the signing identifier stable across versions. Existing keychain items
created by older signatures may require one approval or a new sign-in. A
successful release signature does not prove that existing keychain grants
have migrated. Do not re-sign these release binaries with a local certificate:
that replaces the Developer ID signature and removes the entitlements, so the
protected keychain is no longer available to that copy.

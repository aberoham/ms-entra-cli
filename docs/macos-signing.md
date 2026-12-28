# macOS release signing

macOS release binaries use Developer ID with a stable identifier, hardened
runtime, and an Apple timestamp. Signing fails closed when credentials are
missing or the signature does not match the configured team and identity.

The `release` GitHub environment holds `MACOS_CERTIFICATE_P12_BASE64` (the
base64-encoded, password-protected PKCS #12 certificate/private-key bundle)
and `MACOS_CERTIFICATE_PASSWORD`. Its variables are `MACOS_SIGNING_IDENTITY`
(the certificate SHA-1 fingerprint) and `APPLE_TEAM_ID`. Restrict this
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

The signing job also notarizes each binary with the team API key. `APPLE_NOTARY_KEY_P8_BASE64` is a `release` environment secret; `APPLE_NOTARY_KEY_ID` and `APPLE_NOTARY_ISSUER_ID` are variables. The key reaches only the sign step, and is decoded into a private temporary directory for one submission. The job fails unless Apple returns `Accepted`. A bare binary cannot be stapled, so Gatekeeper checks the ticket online the first time a quarantined copy runs.

Signing runs after compilation and before release checksums are generated.
Keep the signing identifier stable across versions. Existing keychain items
created by older signatures may require one approval or a new sign-in. A
successful release signature does not prove that existing keychain grants
have migrated. Do not re-sign these release binaries with a local certificate.

## Local builds signed with your own certificate

`contrib/resign.sh` signs a source build with a self-signed certificate from
your login keychain, so that a keychain "Always Allow" grant outlasts a
rebuild. That convenience is weaker than a Developer ID release signature,
and it is worth knowing how.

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
- Use the certificate for this tool only, and keep it in the login keychain,
  which locks when you log out.
- If the key may have been used by something else, delete the certificate in
  Keychain Access and run `entra auth logout` then `entra auth login`. The new
  keychain item has no grant for the old certificate.

A build left ad-hoc signed has none of this exposure: its grant names that
exact binary, which is why macOS asks again after every rebuild. Release
binaries are signed with a Developer ID key that is not on your machine.

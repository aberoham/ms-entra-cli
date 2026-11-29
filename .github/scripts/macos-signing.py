#!/usr/bin/env python3
"""Sign the release app bundle using an isolated, short-lived macOS keychain."""

import argparse
import base64
import datetime
import fnmatch
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import secrets
import shlex
import shutil
import subprocess
import tempfile

SECRET_SETTINGS = {"MACOS_CERTIFICATE_P12_BASE64", "MACOS_CERTIFICATE_PASSWORD",
                   "APPLE_NOTARY_KEY_P8_BASE64", "MACOS_PROVISIONING_PROFILE_BASE64"}
EXECUTABLE = "entra"
# A release must not ship a profile that will expire soon after: once the
# profile has expired, macOS refuses to launch the restricted entitlements.
PROFILE_MARGIN = datetime.timedelta(days=30)


def run(*args, stdout_only=False):
    # Child tools receive paths or explicit arguments, never the secret environment.
    child_env = {key: value for key, value in os.environ.items() if key not in SECRET_SETTINGS}
    result = subprocess.run(args, capture_output=True, text=True, env=child_env)
    if result.returncode:
        # Do not include argv: security import receives the bundle password.
        raise RuntimeError(f"{args[0]} failed: {result.stderr.strip()}")
    if stdout_only or args[0] == "xcrun":
        return result.stdout
    return result.stdout + result.stderr


def required(name):
    value = os.environ.get(name, "")
    if not value:
        raise RuntimeError(f"Missing required setting: {name}")
    return value


def decode_secret(name):
    # Tolerate line wrapping or a trailing newline from `base64 | gh secret set`.
    return base64.b64decode("".join(required(name).split()), validate=True)


def state_file():
    return Path(required("RUNNER_TEMP")) / "macos-signing-state.json"


def prepare():
    state_path = state_file()
    if state_path.exists():
        raise RuntimeError("Signing state already exists; clean up before retrying")
    identity = required("MACOS_SIGNING_IDENTITY")
    team = required("APPLE_TEAM_ID")
    if not re.fullmatch(r"[0-9A-Fa-f]{40}", identity):
        raise RuntimeError("MACOS_SIGNING_IDENTITY must be a certificate SHA-1")
    if not re.fullmatch(r"[A-Z0-9]{10}", team):
        raise RuntimeError("Invalid APPLE_TEAM_ID")
    bundle = decode_secret("MACOS_CERTIFICATE_P12_BASE64")
    password = required("MACOS_CERTIFICATE_PASSWORD")
    directory = Path(tempfile.mkdtemp(prefix="macos-signing-", dir=required("RUNNER_TEMP")))
    keychain = str(directory / "release.keychain-db")
    original = shlex.split(run("security", "list-keychains", "-d", "user"))
    state = {"directory": str(directory), "keychain": keychain, "original": original,
             "identity": identity, "team": team}
    state_path.write_text(json.dumps(state))
    bundle_path = directory / "identity.p12"
    bundle_path.write_bytes(bundle)
    keychain_password = secrets.token_urlsafe(32)
    run("security", "create-keychain", "-p", keychain_password, keychain)
    run("security", "set-keychain-settings", "-lut", "7200", keychain)
    run("security", "unlock-keychain", "-p", keychain_password, keychain)
    run("security", "list-keychains", "-d", "user", "-s", keychain, *original)
    intermediate = Path(__file__).resolve().parent.parent / "certificates" / "DeveloperIDG2CA.pem"
    run("security", "import", str(intermediate), "-k", keychain)
    run("security", "import", str(bundle_path), "-k", keychain, "-P", password,
        "-T", "/usr/bin/codesign")
    run("security", "set-key-partition-list", "-S", "apple-tool:,apple:,codesign:",
        "-s", "-k", keychain_password, keychain)
    bundle_path.unlink()
    identities = run("security", "find-identity", "-v", "-p", "codesigning", keychain)
    if identity.upper() not in identities or "1 valid identities found" not in identities:
        raise RuntimeError("Expected exactly one valid signing identity matching the configured fingerprint")
    print("Prepared isolated Developer ID signing keychain")


def entitlements(team, identifier):
    """Return the entitlements the release bundle is signed with.

    The application identifier ties the data protection keychain to this
    team and bundle, and the one access group is the group `entra` names in
    every keychain query (`src/protected.rs`).
    """
    application = f"{team}.{identifier}"
    return {
        "com.apple.application-identifier": application,
        "com.apple.developer.team-identifier": team,
        "keychain-access-groups": [application],
    }


def info_plist(identifier, version):
    """Return the bundle's Info.plist for a release version such as 0.7.0-rc.1."""
    core = version.split("+", 1)[0].split("-", 1)[0]
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", core):
        raise RuntimeError(f"Invalid release version: {version}")
    return {
        "CFBundleIdentifier": identifier,
        "CFBundleExecutable": EXECUTABLE,
        "CFBundleName": "Entra",
        "CFBundlePackageType": "APPL",
        "CFBundleInfoDictionaryVersion": "6.0",
        # Both keys must be numeric; the full version is in `entra version`.
        "CFBundleShortVersionString": core,
        "CFBundleVersion": core,
        # A command-line tool: no Dock icon and no menu bar.
        "LSUIElement": True,
    }


def check_profile(profile, wanted, team, identity, now):
    """Fail unless a decoded provisioning profile authorises the signing certificate and
    every wanted entitlement."""
    if team not in profile.get("TeamIdentifier", []):
        raise RuntimeError("Provisioning profile belongs to another team")
    # The certificate fingerprint is the SHA-1 of its DER encoding. A profile
    # made for an earlier certificate would sign cleanly and fail at launch.
    fingerprints = {hashlib.sha1(der).hexdigest().upper()  # noqa: S324 - fingerprint, not security
                    for der in profile.get("DeveloperCertificates", [])}
    if identity.upper() not in fingerprints:
        raise RuntimeError("Provisioning profile does not include the signing certificate")
    if profile.get("ProvisionsAllDevices") is not True:
        raise RuntimeError("Provisioning profile is not a Developer ID profile for all devices")
    expires = profile.get("ExpirationDate")
    if not isinstance(expires, datetime.datetime):
        raise RuntimeError("Provisioning profile has no expiry date")
    if expires.tzinfo is None:
        expires = expires.replace(tzinfo=datetime.UTC)
    if expires < now + PROFILE_MARGIN:
        raise RuntimeError(f"Provisioning profile expires on {expires:%Y-%m-%d}; renew it")
    allowed = profile.get("Entitlements", {})
    for key in ("com.apple.application-identifier", "com.apple.developer.team-identifier"):
        if allowed.get(key) != wanted[key]:
            raise RuntimeError(f"Provisioning profile does not authorise {key}={wanted[key]}")
    patterns = allowed.get("keychain-access-groups", [])
    for group in wanted["keychain-access-groups"]:
        if not any(fnmatch.fnmatchcase(group, pattern) for pattern in patterns):
            raise RuntimeError(f"Provisioning profile does not authorise access group {group}")


def assemble(bundle, identifier, version, directory):
    """Write Info.plist and the profile into the bundle; return the entitlements file."""
    executable = bundle / "Contents" / "MacOS" / EXECUTABLE
    if bundle.suffix != ".app" or not executable.is_file():
        raise RuntimeError(f"Expected an app bundle containing Contents/MacOS/{EXECUTABLE}")
    state = json.loads(state_file().read_text())
    team = state["team"]
    (bundle / "Contents" / "Info.plist").write_bytes(
        plistlib.dumps(info_plist(identifier, version)))
    profile_path = bundle / "Contents" / "embedded.provisionprofile"
    profile_path.write_bytes(decode_secret("MACOS_PROVISIONING_PROFILE_BASE64"))
    profile = plistlib.loads(run("security", "cms", "-D", "-i", str(profile_path),
                                 stdout_only=True).encode())
    wanted = entitlements(team, identifier)
    check_profile(profile, wanted, team, state["identity"], datetime.datetime.now(datetime.UTC))
    entitlements_path = Path(directory) / "entitlements.plist"
    entitlements_path.write_bytes(plistlib.dumps(wanted))
    return wanted, entitlements_path


def verify(bundle, identifier, team, wanted):
    """Check the signature's identity, chain, runtime and exact entitlements."""
    run("codesign", "--verify", "--strict", "--deep", "--verbose=2", str(bundle))
    details = run("codesign", "-dvvv", str(bundle))
    expected = [f"Identifier={identifier}\n", f"TeamIdentifier={team}\n",
                "Authority=Developer ID Application:", "Authority=Developer ID Certification Authority",
                "Authority=Apple Root CA", "Timestamp=", "(runtime)"]
    if any(value not in details for value in expected):
        raise RuntimeError("Signature is missing the expected identity, chain, timestamp or hardened runtime")
    signed = run("codesign", "-d", "--entitlements", "-", "--xml", str(bundle), stdout_only=True)
    if plistlib.loads(signed.encode()) != wanted:
        raise RuntimeError("Signed entitlements differ from the entitlements requested")
    print(details)
    print(run("codesign", "-d", "-r-", str(bundle)))


def notarize(bundle, directory):
    """Notarise a zip of the bundle and staple the ticket to the bundle itself."""
    with tempfile.TemporaryDirectory(prefix="notarize-", dir=directory) as temp:
        archive = Path(temp) / "submission.zip"
        # ditto keeps the bundle's structure and signature intact in the zip.
        run("ditto", "-c", "-k", "--keepParent", str(bundle), str(archive))
        # Decode only for this submission and wait; TemporaryDirectory removes
        # the key on success or error. The job cleanup also covers cancellation.
        key = Path(temp) / "AuthKey.p8"
        key.write_bytes(decode_secret("APPLE_NOTARY_KEY_P8_BASE64"))
        auth = ["--key", str(key), "--key-id", required("APPLE_NOTARY_KEY_ID"),
                "--issuer", required("APPLE_NOTARY_ISSUER_ID")]
        submission = json.loads(run("xcrun", "notarytool", "submit", str(archive),
                                    *auth, "--output-format", "json"))
        print("Apple notarization submission:", submission["id"], flush=True)
        submission = json.loads(run("xcrun", "notarytool", "wait", submission["id"],
                                    *auth, "--timeout", "45m", "--output-format", "json"))
        print(json.dumps(submission, indent=2), flush=True)
        if submission.get("status") != "Accepted":
            raise RuntimeError("Apple did not accept the notarization submission")
    run("xcrun", "stapler", "staple", str(bundle))
    run("xcrun", "stapler", "validate", str(bundle))
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as summary:
            summary.write(f"Notarized and stapled `{bundle.name}`: `{submission['id']}` (Accepted).\n")


def make_readable(bundle):
    """Let every user read the bundle.

    The helper runs under umask 077 to keep credentials private, so the files
    it, codesign and stapler create would otherwise be readable only by the
    runner's user. Modes are not part of the signature.
    """
    for path in [bundle, *bundle.rglob("*")]:
        if path.is_symlink():
            continue
        if path.is_dir() or os.access(path, os.X_OK):
            path.chmod(0o755)
        else:
            path.chmod(0o644)


def sign(bundle, identifier, version, should_notarize):
    state = json.loads(state_file().read_text())
    bundle = Path(bundle).resolve(strict=True)
    if not re.fullmatch(r"[A-Za-z0-9.-]+", identifier):
        raise RuntimeError("Invalid signing identifier")
    with tempfile.TemporaryDirectory(prefix="entitlements-", dir=state["directory"]) as temp:
        wanted, entitlements_path = assemble(bundle, identifier, version, temp)
        run("codesign", "--force", "--options", "runtime", "--timestamp", "--keychain",
            state["keychain"], "--sign", state["identity"], "--identifier", identifier,
            "--entitlements", str(entitlements_path), str(bundle))
    verify(bundle, identifier, state["team"], wanted)
    if should_notarize:
        notarize(bundle, state["directory"])
    make_readable(bundle)


def cleanup():
    path = state_file()
    if not path.exists():
        return
    state = json.loads(path.read_text())
    try:
        if Path(state["keychain"]).exists():
            run("security", "delete-keychain", state["keychain"])
    finally:
        try:
            run("security", "list-keychains", "-d", "user", "-s", *state["original"])
        finally:
            shutil.rmtree(state["directory"])
            path.unlink()
    print("Removed signing credentials and restored the keychain search list")


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("prepare")
    commands.add_parser("cleanup")
    signing = commands.add_parser("sign")
    signing.add_argument("bundle")
    signing.add_argument("identifier")
    signing.add_argument("--version", required=True)
    signing.add_argument("--notarize", action="store_true")
    args = parser.parse_args()
    if args.command == "prepare":
        prepare()
    elif args.command == "cleanup":
        cleanup()
    else:
        sign(args.bundle, args.identifier, args.version, args.notarize)


if __name__ == "__main__":
    main()

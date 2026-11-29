"""Credential-free tests of bundle signing, key lifetime and fail-closed notarization."""
import base64
import datetime
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import plistlib
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("signing", Path(__file__).with_name("macos-signing.py"))
signing = importlib.util.module_from_spec(spec)
spec.loader.exec_module(signing)


TEAM = "2VLHJGU477"
IDENTIFIER = "com.aberoham.entra"
CERTIFICATE = b"synthetic DER certificate"
IDENTITY = hashlib.sha1(CERTIFICATE).hexdigest().upper()  # noqa: S324 - test fingerprint
NOW = datetime.datetime(2026, 1, 1, tzinfo=datetime.UTC)


def valid_profile():
    return {
        "TeamIdentifier": [TEAM],
        "ProvisionsAllDevices": True,
        "DeveloperCertificates": [b"another certificate", CERTIFICATE],
        "ExpirationDate": datetime.datetime(2040, 1, 1),
        "Entitlements": {
            "com.apple.application-identifier": f"{TEAM}.{IDENTIFIER}",
            "com.apple.developer.team-identifier": TEAM,
            "keychain-access-groups": [f"{TEAM}.*"],
        },
    }


def make_bundle(directory):
    bundle = directory / "Entra.app"
    (bundle / "Contents" / "MacOS").mkdir(parents=True)
    (bundle / "Contents" / "MacOS" / "entra").write_bytes(b"fake binary; never executed")
    return bundle


class SignTests(unittest.TestCase):
    def sign_bundle(self, status="Accepted", fail=False, profile=None, signed=None,
                    notarize=True, env_extra=None):
        """Run sign() against a fake bundle with every tool mocked; return calls and bundle."""
        profile = valid_profile() if profile is None else profile
        signed = signing.entitlements(TEAM, IDENTIFIER) if signed is None else signed
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        directory = Path(temp.name)
        bundle = make_bundle(directory)
        state = {"directory": temp.name, "keychain": "fake", "identity": IDENTITY.lower(),
                 "team": TEAM}
        (directory / "macos-signing-state.json").write_text(json.dumps(state))
        calls = self.calls = []

        def tool(*args, stdout_only=False):
            calls.append(args)
            if args[0] == "xcrun" and args[1] == "notarytool":
                key = Path(args[args.index("--key") + 1])
                self.assertTrue(key.is_file())
                self.assertEqual(key.stat().st_mode & 0o777, 0o600)
                if fail:
                    raise RuntimeError("simulated service failure")
                return json.dumps({"id": "test-submission", "status": status})
            if args[:2] == ("security", "cms"):
                return plistlib.dumps(profile).decode()
            if args[:2] == ("codesign", "-dvvv"):
                return (f"Identifier={IDENTIFIER}\nTeamIdentifier={TEAM}\n"
                        "Authority=Developer ID Application: Example\n"
                        "Authority=Developer ID Certification Authority\n"
                        "Authority=Apple Root CA\nTimestamp=test\n(runtime)\n")
            if args[:3] == ("codesign", "-d", "--entitlements"):
                return plistlib.dumps(signed).decode()
            if args[:2] == ("codesign", "--force"):
                entitlements = Path(args[args.index("--entitlements") + 1])
                self.assertEqual(plistlib.loads(entitlements.read_bytes()),
                                 signing.entitlements(TEAM, IDENTIFIER))
            return ""

        env = {"RUNNER_TEMP": temp.name,
               "APPLE_NOTARY_KEY_P8_BASE64": base64.b64encode(b"test fixture").decode(),
               "APPLE_NOTARY_KEY_ID": "TEST", "APPLE_NOTARY_ISSUER_ID": "TEST",
               "MACOS_PROVISIONING_PROFILE_BASE64": base64.b64encode(b"test profile").decode()}
        env.update(env_extra or {})
        old_umask = os.umask(0o077)
        try:
            with patch.dict(os.environ, env, clear=True), \
                    patch.object(signing, "run", side_effect=tool):
                signing.sign(bundle, IDENTIFIER, "0.7.0-rc.1", notarize)
        finally:
            os.umask(old_umask)
            self.assertEqual(list(directory.rglob("*.p8")), [])
            self.assertEqual(list(directory.glob("notarize-*")), [])
            self.assertEqual(list(directory.glob("entitlements-*")), [])
        return calls, bundle

    def test_accepted_submission_staples_the_bundle_and_removes_key(self):
        calls, bundle = self.sign_bundle()
        self.assertIn(("xcrun", "stapler", "staple", str(bundle.resolve())), calls)
        self.assertIn(("xcrun", "stapler", "validate", str(bundle.resolve())), calls)
        zipped = next(call for call in calls if call[0] == "ditto")
        self.assertEqual(zipped[1:4], ("-c", "-k", "--keepParent"))
        info = plistlib.loads((bundle / "Contents" / "Info.plist").read_bytes())
        self.assertEqual(info["CFBundleIdentifier"], IDENTIFIER)
        self.assertEqual(info["CFBundleExecutable"], "entra")
        self.assertEqual(info["CFBundleShortVersionString"], "0.7.0")
        self.assertIs(info["LSUIElement"], True)
        self.assertEqual((bundle / "Contents" / "embedded.provisionprofile").read_bytes(),
                         b"test profile")
        for path in [bundle, *bundle.rglob("*")]:
            with self.subTest(str(path.relative_to(bundle.parent))):
                self.assertEqual(path.stat().st_mode & 0o044, 0o044)

    def test_rejection_fails_without_stapling(self):
        with self.assertRaises(RuntimeError):
            self.sign_bundle(status="Invalid")
        self.assertTrue(any(call[:2] == ("xcrun", "notarytool") for call in self.calls))
        self.assertFalse(any(call[:2] == ("xcrun", "stapler") for call in self.calls))

    def test_tool_failure_removes_key(self):
        with self.assertRaises(RuntimeError):
            self.sign_bundle(fail=True)

    def test_missing_profile_secret_fails_before_signing(self):
        with self.assertRaisesRegex(RuntimeError, "MACOS_PROVISIONING_PROFILE_BASE64"):
            self.sign_bundle(env_extra={"MACOS_PROVISIONING_PROFILE_BASE64": ""})
        self.assertFalse(any(call[0] == "codesign" for call in self.calls))

    def test_unauthorised_profile_fails_before_signing(self):
        profile = valid_profile()
        profile["Entitlements"]["keychain-access-groups"] = ["AAAAAAAAAA.*"]
        with self.assertRaisesRegex(RuntimeError, "access group"):
            self.sign_bundle(profile=profile)
        self.assertFalse(any(call[0] == "codesign" for call in self.calls))

    def test_signed_entitlements_must_match_exactly(self):
        signed = signing.entitlements(TEAM, IDENTIFIER)
        signed["keychain-access-groups"].append(f"{TEAM}.extra")
        with self.assertRaisesRegex(RuntimeError, "entitlements differ"):
            self.sign_bundle(signed=signed, notarize=False)

    def test_a_bare_binary_is_refused(self):
        with tempfile.TemporaryDirectory() as temp:
            binary = Path(temp) / "entra"
            binary.write_bytes(b"fake")
            state = {"directory": temp, "keychain": "fake", "identity": "fake", "team": TEAM}
            (Path(temp) / "macos-signing-state.json").write_text(json.dumps(state))
            with patch.dict(os.environ, {"RUNNER_TEMP": temp}, clear=True), \
                    patch.object(signing, "run") as tool:
                with self.assertRaisesRegex(RuntimeError, "app bundle"):
                    signing.sign(binary, IDENTIFIER, "0.7.0", False)
                tool.assert_not_called()

    def test_subprocesses_do_not_inherit_secret_environment(self):
        secrets = {name: "test fixture" for name in signing.SECRET_SETTINGS}
        self.assertIn("MACOS_PROVISIONING_PROFILE_BASE64", secrets)
        with patch.dict(os.environ, secrets), patch.object(signing.subprocess, "run") as run:
            run.return_value.returncode = 0
            run.return_value.stdout = run.return_value.stderr = ""
            signing.run("codesign", "--verify", "fake")
            self.assertTrue(set(secrets).isdisjoint(run.call_args.kwargs["env"]))


class ProfileTests(unittest.TestCase):
    def check(self, profile):
        signing.check_profile(profile, signing.entitlements(TEAM, IDENTIFIER), TEAM, IDENTITY, NOW)

    def test_valid_profile_with_wildcard_group_passes(self):
        self.check(valid_profile())

    def test_exact_group_passes(self):
        profile = valid_profile()
        profile["Entitlements"]["keychain-access-groups"] = [f"{TEAM}.{IDENTIFIER}"]
        self.check(profile)

    def test_each_mismatch_fails(self):
        cases = {
            "another team": lambda p: p.update(TeamIdentifier=["AAAAAAAAAA"]),
            "signing certificate": lambda p: p.update(DeveloperCertificates=[b"old"]),
            "Developer ID": lambda p: p.pop("ProvisionsAllDevices"),
            "expires": lambda p: p.update(ExpirationDate=datetime.datetime(2026, 1, 15)),
            "no expiry": lambda p: p.pop("ExpirationDate"),
            "application-identifier": lambda p: p["Entitlements"].update(
                {"com.apple.application-identifier": f"{TEAM}.com.example.other"}),
            "team-identifier": lambda p: p["Entitlements"].pop(
                "com.apple.developer.team-identifier"),
            "access group": lambda p: p["Entitlements"].pop("keychain-access-groups"),
        }
        for message, change in cases.items():
            with self.subTest(message):
                profile = valid_profile()
                change(profile)
                with self.assertRaisesRegex(RuntimeError, message):
                    self.check(profile)


class InfoPlistTests(unittest.TestCase):
    def test_prerelease_and_build_metadata_are_dropped_from_bundle_versions(self):
        for version in ["0.7.0", "0.7.0-rc.1", "0.7.0+build.5"]:
            with self.subTest(version):
                info = signing.info_plist(IDENTIFIER, version)
                self.assertEqual(info["CFBundleShortVersionString"], "0.7.0")
                self.assertEqual(info["CFBundleVersion"], "0.7.0")

    def test_invalid_version_is_refused(self):
        for version in ["v0.7.0", "0.7", ""]:
            with self.subTest(version), self.assertRaises(RuntimeError):
                signing.info_plist(IDENTIFIER, version)


class DecodeSecretTests(unittest.TestCase):
    def test_wrapped_or_newline_terminated_base64_decodes(self):
        encoded = base64.b64encode(b"synthetic bytes " * 8).decode()
        wrapped = "\n".join(encoded[i:i + 20] for i in range(0, len(encoded), 20)) + "\n"
        with patch.dict(os.environ, {"EXAMPLE_SECRET": wrapped}):
            self.assertEqual(signing.decode_secret("EXAMPLE_SECRET"), b"synthetic bytes " * 8)

    def test_non_base64_is_rejected(self):
        with patch.dict(os.environ, {"EXAMPLE_SECRET": "not*base64"}):
            with self.assertRaises(ValueError):
                signing.decode_secret("EXAMPLE_SECRET")


if __name__ == "__main__":
    unittest.main()

"""Read the App Group (and team / app id) out of whatever signed the build.

    python tools/profileinfo/profileinfo.py <file> [<file> ...]

Accepts

  *.mobileprovision   a provisioning profile as downloaded from Apple
  *.ipa               an IPA — prints the profile of the app AND of every
                      extension inside it, one block each
  *.p12               a signing certificate (asks for its password unless one
                      is given as `--password`)

WHY THIS EXISTS
---------------
"Which App Group did the signer give me?" is the question every re-signed
build raises, and the answer is NOT in the certificate — a certificate names
a team and nothing else. The App Group lives in the ENTITLEMENTS of the
provisioning profile (`com.apple.security.application-groups`), and a
re-signer (Feather, Sideloadly, ESign) mints a profile for our bundle id that
carries a group of ITS OWN team. `group.com.vkturnproxy.app` is owned by team
CDMQ33VFQC, so it can never appear there; whatever DOES appear is the group
the app could use instead (see `AppGroup.current` on the Swift side).

An IPA carries one `embedded.mobileprovision` per bundle — the app, the
PacketTunnel extension and the widget — and they are printed SEPARATELY on
purpose: an App Group only works when the app and the extension list the SAME
group, and "it is in the app's profile" says nothing about the extension's.

The same information is also printed by the app itself, in Logs, when the
container is missing: `AppEntitlements.appGroupDiagnosis` names the team that
signed the build and every App Group it does have. This script is for
inspecting a build BEFORE installing it.
"""
import plistlib
import sys
import zipfile


def parse_profile(blob):
    """The XML plist inside a CMS blob, or None."""
    start = blob.find(b"<?xml")
    end = blob.find(b"</plist>")
    if start < 0 or end < 0:
        return None
    try:
        return plistlib.loads(blob[start : end + len(b"</plist>")])
    except Exception:
        return None


def report_profile(label, blob):
    profile = parse_profile(blob)
    if profile is None:
        print(f"--- {label}\n    not a provisioning profile (no XML plist inside)")
        return None
    ent = profile.get("Entitlements", {})
    groups = ent.get("com.apple.security.application-groups")
    print(f"--- {label}")
    print(f"    Name        : {profile.get('Name')}")
    print(f"    Team        : {', '.join(profile.get('TeamIdentifier') or []) or '?'}")
    print(f"    App ID      : {ent.get('application-identifier')}")
    print(f"    App Groups  : {', '.join(groups) if groups else 'NONE — this profile grants no App Group'}")
    print(f"    Keychain    : {', '.join(ent.get('keychain-access-groups') or []) or '?'}")
    print(f"    Expires     : {profile.get('ExpirationDate')}")
    print(f"    For all devs: {'yes' if profile.get('ProvisionsAllDevices') else 'no (device list)'}")
    return groups


def report_ipa(path):
    with zipfile.ZipFile(path) as archive:
        found = 0
        groups_by_bundle = {}
        for name in archive.namelist():
            if not name.endswith("embedded.mobileprovision"):
                continue
            found += 1
            groups = report_profile(name, archive.read(name))
            groups_by_bundle[name.rsplit("/", 1)[0]] = groups or []
        if not found:
            print("    no embedded.mobileprovision anywhere — the IPA is UNSIGNED "
                  "(this repository's CI artifact is exactly that: sign it first)")
            return
        # The one failure that looks like success: each bundle is fine on its
        # own, but the app and the extension do not share a single group.
        shared = None
        for bundle, groups in groups_by_bundle.items():
            if "Payload/" not in bundle:
                continue
            shared = set(groups) if shared is None else shared & set(groups)
        print()
        if shared:
            print(f"SHARED by every bundle: {', '.join(sorted(shared))}")
        else:
            print("SHARED by every bundle: NONE — the app and its extension must "
                  "list the SAME group, or the container is unreachable to one of them")


def report_p12(path, password):
    try:
        from cryptography.hazmat.primitives.serialization import pkcs12
    except ImportError:
        print("    the `cryptography` module is not installed (pip install cryptography)")
        return
    with open(path, "rb") as handle:
        blob = handle.read()
    candidates = [password] if password is not None else ["", "1", "123", "1234", "0000", "password"]
    for attempt in candidates:
        try:
            _, cert, _ = pkcs12.load_key_and_certificates(blob, attempt.encode())
        except Exception:
            continue
        if cert is None:
            continue
        subject = cert.subject.rfc4514_string()
        print(f"--- {path}  (password: {attempt!r})")
        print(f"    Subject     : {subject}")
        print(f"    Expires     : {cert.not_valid_after_utc if hasattr(cert, 'not_valid_after_utc') else cert.not_valid_after}")
        print("    The team id is the OU / UID in the subject — it is the same id "
              "that prefixes every App Group the profile grants.")
        return
    print("    could not open the certificate with the tried passwords")


def main(argv):
    paths = [a for a in argv if not a.startswith("--")]
    password = None
    for arg in argv:
        if arg.startswith("--password="):
            password = arg.split("=", 1)[1]
    if not paths:
        print(__doc__)
        return 1
    for path in paths:
        print(f"===== {path}")
        lower = path.lower()
        if lower.endswith(".ipa"):
            report_ipa(path)
        elif lower.endswith(".p12"):
            report_p12(path, password)
        else:
            try:
                with open(path, "rb") as handle:
                    report_profile(path, handle.read())
            except OSError as error:
                print(f"    cannot read: {error}")
        print()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

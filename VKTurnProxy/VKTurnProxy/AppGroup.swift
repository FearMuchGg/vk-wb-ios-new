// AppGroup.swift
//
// WHICH App Group container — and which Keychain group — this build may actually
// use, resolved once from the entitlements the build was SIGNED with, instead of
// from a literal baked into the source.
//
// Why this exists
// ---------------
// An App Group is globally unique and owned by the team that registered it.
// `group.com.vkturnproxy.app` belongs to CDMQ33VFQC — the team of the official
// build — so a build re-signed by somebody else can NEVER be granted it. Every
// re-signer (Feather, Sideloadly, ESign) substitutes its own team, its own App
// ID and its own groups; the entitlements of such a build typically carry FIVE
// ordinary groups (`group.e7646f4c0fb134c4.1` … `.5`), all of which are usable
// and none of which is ours.
//
// While this file did not exist, all fourteen cross-process paths below asked
// for the one group such a build cannot have, got nil, and degraded: no vpn.log,
// no cred cache, no captured captcha profile, no WRAP-A device id. The app said
// so honestly (`AppEntitlements.appGroupDiagnosis`) and could do nothing about
// it. Asking the question "which group do I have?" instead of "do I have OUR
// group?" turns that whole class of failure into working storage.
//
// The Keychain had the same shape of bug and a nastier one — see
// `sharedKeychainGroup` below: the fallback there was the PROCESS DEFAULT group,
// which is derived from the bundle id and therefore DIFFERENT in the app and the
// extension. So on a re-signed build the app saved the VK/WB cookie into a
// keychain the extension could not open, and the symptom was "no valid cookie"
// while the account on screen was logged in.
//
// What this does NOT change
// -------------------------
// The container that is used is still the OS's: an App Group is only shared
// between the app and its extension when BOTH signatures list the same one. The
// re-signer stamps the same group list onto every bundle it signs, so both sides
// resolve the same identifier here — but that is a property of the signer, not
// something this code can enforce. When the two disagree, `vpn.log` will show
// two separate files and nothing will say why, which is exactly why the choice
// is DETERMINISTIC (below) and logged once per process.
//
// 🚨 Determinism is the whole safety property. Both processes run this same
// resolver against their own signature; if it could answer differently for the
// same granted set, the app and the extension would sit in different containers
// and the failure would be silent. So the order is fixed: the canonical group
// first when granted, otherwise the granted identifiers in SORTED order — never
// "whatever the array happened to hold first", because the array order is the
// signer's business.
//
// A build whose signature cannot be read keeps the OLD behaviour verbatim
// (ask for the canonical group and degrade if it is absent): refusing to act on
// a guess must not turn a working build into a broken one.

import Foundation
import Security

enum AppGroup {
    /// The group registered by the team that owns this app. Present on any
    /// correctly signed build; never present on a re-signed one.
    static let canonical = "group.com.vkturnproxy.app"

    /// The group this build will actually use, or nil when the signature grants
    /// none and cannot be read either.
    ///
    /// Resolved ONCE per process on first use — `AppEntitlements.current` parses
    /// the Mach-O to answer, and no call site needs a fresher answer than the
    /// signature it was launched with.
    static let current: String? = resolve()

    /// The shared container, or nil when this build has no usable group.
    ///
    /// Every caller treats nil as "this build cannot share state" and degrades
    /// the way it always has — no log file, no cred cache — rather than failing
    /// the operation. See `BackupManager.resetTurnCache` for the rule that an
    /// absent container is "nothing to delete", not an error.
    static var containerURL: URL? {
        guard let id = current else { return nil }
        if let url = FileManager.default.containerURL(
            forSecurityApplicationGroupIdentifier: id
        ) {
            return url
        }
        // The grant is there but the system did not materialise THAT group —
        // ask about the rest before giving up. Same sorted order on both sides,
        // so a fallback here cannot split the app from the extension either.
        for other in grantedGroups.sorted() where other != id {
            if let url = FileManager.default.containerURL(
                forSecurityApplicationGroupIdentifier: other
            ) {
                return url
            }
        }
        return nil
    }

    /// `UserDefaults` over the shared suite, or nil when this build has no
    /// usable group. Same degradation rule as `containerURL`.
    ///
    /// NOTE: `UserDefaults(suiteName:)` does NOT return nil for a suite it
    /// cannot reach — it answers an empty store — so callers must go through
    /// this function rather than passing a literal, or a re-signed build reads
    /// "no saved value" and overwrites shared state with defaults.
    static func defaults() -> UserDefaults? {
        guard let id = current else { return nil }
        return UserDefaults(suiteName: id)
    }

    /// What this process's signature actually grants. Empty when it cannot be
    /// read — the caller then keeps the pre-existing behaviour.
    private static var grantedGroups: [String] {
        let e = AppEntitlements.current
        return e.error == nil ? e.applicationGroups : []
    }

    // MARK: - The shared keychain group
    //
    // The same problem in the Keychain: `$(AppIdentifierPrefix)com.vkturnproxy.shared`
    // expands to the OFFICIAL team's prefix, which a re-signed build is not
    // entitled to. There the old code already fell back to the process default
    // group, and on a re-signed build that is WRONG in a way that is invisible:
    // the default group is derived from the bundle id, so the app resolves
    // `…com.vkturnproxy.app` while the extension resolves `…com.vkturnproxy.app.tunnel`
    // — two different keychains, and the cookie the app just saved reads back as
    // nil in the extension. VKAuth/WBAuth then report "no valid cookie in
    // Keychain" while the app happily shows a logged-in account.
    //
    // A re-signer grants `<TEAM>.*` (a wildcard — see the profile this was
    // written against: `keychain-access-groups = ["TD7NS5K83C.*", "com.apple.token"]`),
    // which entitles us to ANY name under that team's prefix, so the suffix our
    // entitlements file names can be re-prefixed with the signing team. That is
    // a name BOTH processes compute identically, which is the whole point.
    private static let keychainSuffix = "com.vkturnproxy.shared"

    /// The keychain group to scope shared items to, or nil for the process
    /// default (which is NOT shared between app and extension — see above).
    static let sharedKeychainGroup: String? = resolveKeychainGroup()

    /// The group to name, decided from the granted list with no I/O — the same
    /// split as `pick(granted:)`, and for the same reason: the interesting half
    /// is order and precedence, and that must be assertable without a signature.
    ///
    /// Precedence:
    ///   1. an explicit grant for OUR suffix wins, whatever team prefixes it;
    ///   2. otherwise a team wildcard, re-prefixed with our suffix;
    ///   3. otherwise nil.
    ///
    /// Case 2 is the one that is not certain by construction — whether iOS
    /// resolves `TEAM.*` to a name spelled on the fly, or insists the literal
    /// string be listed, is undocumented. The caller therefore PROBES the
    /// derived name before using it (see `resolveKeychainGroup`): the fallback
    /// has to stay the old process-default behaviour, not a build in which every
    /// cookie write fails with -34018.
    static func pickKeychainGroup(granted: [String]) -> String? {
        if let exact = granted.first(where: { $0.hasSuffix("." + keychainSuffix) }) {
            return exact
        }
        guard let wildcard = granted.filter({ $0.hasSuffix(".*") }).sorted().first else {
            return nil
        }
        let prefix = String(wildcard.dropLast(2))   // drop ".*"
        return prefix.isEmpty ? nil : prefix + "." + keychainSuffix
    }

    private static func resolveKeychainGroup() -> String? {
        let e = AppEntitlements.current
        // Unreadable signature: keep the old behaviour rather than guess.
        guard e.error == nil else { return "CDMQ33VFQC." + keychainSuffix }
        guard let chosen = pickKeychainGroup(granted: e.keychainAccessGroups) else {
            SharedLogger.logDiagnostic(
                "keychain: no group ending in \(keychainSuffix) and no team wildcard "
              + "(entitled: \(e.keychainAccessGroups.joined(separator: ", "))) — "
              + "using the process default, which the extension does NOT share.",
                category: "Keychain")
            return nil
        }
        // A name we DERIVED from a wildcard is only a guess until the system
        // agrees. An explicit grant is not probed: it is spelled in the
        // signature, so it is entitled by definition.
        if e.keychainAccessGroups.contains(chosen) { return chosen }
        if probeKeychainGroup(chosen) { return chosen }
        SharedLogger.logDiagnostic(
            "keychain: \(chosen) derived from a team wildcard is REFUSED by the system "
          + "(entitled: \(e.keychainAccessGroups.joined(separator: ", "))) — "
          + "using the process default, which the extension does NOT share.",
            category: "Keychain")
        return nil
    }

    /// Whether this process may actually write into `group`.
    ///
    /// The only honest way to ask: SecItem reports `errSecMissingEntitlement`
    /// (-34018) for a group the signature does not grant. The probe item is
    /// deleted on success, so a granted group is left untouched — and the whole
    /// call happens once per process, only on a build whose entitlements spell
    /// a wildcard rather than our suffix.
    private static func probeKeychainGroup(_ group: String) -> Bool {
        let account = UUID().uuidString
        let add: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "com.vkturnproxy.keychain-probe",
            kSecAttrAccount as String: account,
            kSecAttrAccessGroup as String: group,
            kSecValueData as String: Data("probe".utf8),
        ]
        guard SecItemAdd(add as CFDictionary, nil) == errSecSuccess else { return false }
        let remove: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "com.vkturnproxy.keychain-probe",
            kSecAttrAccount as String: account,
            kSecAttrAccessGroup as String: group,
        ]
        SecItemDelete(remove as CFDictionary)
        return true
    }

    /// The choice itself, with no I/O: canonical when granted, else the
    /// alphabetically first granted identifier, else nil.
    ///
    /// 🚨 Split out of `resolve()` so the ORDER can be asserted by
    /// `tools/swiftcheck` — the property that matters (both processes picking
    /// the same group from the same set) is about this function alone, and a
    /// decision reachable only through a code signature is a decision nothing
    /// can test.
    static func pick(granted: [String]) -> String? {
        if granted.contains(canonical) { return canonical }
        // Sorted, never "whichever the array held first": the array order is
        // the signer's business, and app and extension may be signed by
        // different tools. Same set ⇒ same answer, deterministically.
        return granted.sorted().first
    }

    private static func resolve() -> String? {
        let e = AppEntitlements.current
        // Unreadable signature: keep asking for the canonical group. A build
        // signed with entitlements in a flavour this reader does not parse
        // (DER-only) would still be correctly signed, and must keep working.
        guard e.error == nil else {
            SharedLogger.logDiagnostic(
                "App Group: entitlements unreadable (\(e.error ?? "?")), assuming \(canonical)",
                category: "AppGroup")
            return canonical
        }
        guard let chosen = pick(granted: e.applicationGroups) else {
            // Signed without Application Groups at all (a free Apple ID cannot
            // grant them). Asking for the canonical group is what this app
            // always did, and it fails the same harmless way.
            return canonical
        }
        if chosen != canonical {
            SharedLogger.logDiagnostic(
                "App Group: \(canonical) is not granted to this build "
              + "(team \(e.effectiveTeam ?? "?"), granted: \(e.applicationGroups.joined(separator: ", "))) "
              + "— using \(chosen) so the shared container still works.",
                category: "AppGroup")
        }
        return chosen
    }
}

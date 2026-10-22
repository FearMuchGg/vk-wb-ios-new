import Foundation
import CryptoKit
import Security

/// WBSessionStore — Keychain-backed storage for the logged-in WB (Wildberries
/// Chat, chat.wb.ru) session used by the WB cred path (see
/// pkg/proxy/creds_wb.go and pkg/wbcreds). The WB shape of VKCookieStore.
///
/// Stored in a SHARED keychain access group so BOTH the main app (Settings
/// login + pre-bootstrap probe) and the PacketTunnel extension (startTunnel)
/// can read it. A session is a credential, so it lives in the Keychain
/// (encrypted) — NEVER in UserDefaults, the backup JSON, or the VPN
/// providerConfiguration.
///
/// What's stored: the three chat.wb.ru cookies — the JWT `wbid-sdk-access-token`
/// (an `access_token` that carries `exp` and the numeric user id in `user`),
/// the httpOnly `wbid-sdk-validation-key` (WKWebView can't read it from
/// document.cookie — only from WKHTTPCookieStore, which is why the harvest
/// goes through getAllCookies), and the `device_id`. `expiry` is the JWT's
/// `exp` (~30 days); the mint uses the session only while it is valid. When
/// the session is past expiry — or chat.wb.ru rejects it server-side (401 →
/// the WB fatal-auth latch, surfaced by wgGetAuthError) — the app re-harvests
/// via the WKWebView login (WBAuthWebView). The toggle that turns WB auth
/// on/off is a separate UserDefaults flag ("WBAuth"); disabling it does NOT
/// delete the session — only `delete()` (the Settings button / sign-out) does.
enum WBSessionStore {
    /// Shared keychain access group — see VKCookieStore.accessGroup for the
    /// full rationale (re-signed IPAs lose the entitlement → process default).
    private static let canonicalAccessGroup = "CDMQ33VFQC.com.vkturnproxy.shared"

    /// The group to scope the item to, or **nil to use this process's default
    /// group** — resolved once, from the entitlements the build was actually
    /// signed with (see VKCookieStore.accessGroup).
    private static let accessGroup: String? = {
        let e = AppEntitlements.current
        if e.error != nil { return canonicalAccessGroup }
        if e.keychainAccessGroups.contains(canonicalAccessGroup) { return canonicalAccessGroup }
        SharedLogger.logDiagnostic(
            "keychain group \(canonicalAccessGroup) is not entitled to this build "
          + "(entitled: \(e.keychainAccessGroups.joined(separator: ", "))) — "
          + "storing the WB session in the process default group instead.",
            category: "Keychain")
        return nil
    }()

    private static let service = "com.vkturnproxy.wbauth"
    private static let account = "session"

    /// The persisted record — the three chat.wb.ru cookies of a logged-in
    /// session, plus the JWT's `exp` and the save time.
    struct Stored: Codable {
        let accessToken: String
        let validationKey: String
        let deviceID: String
        let expiry: Date
        let savedAt: Date
    }

    /// Save (upsert) the session. Overwrites any existing item.
    /// Returns false if the Keychain write fails.
    @discardableResult
    static func save(accessToken: String, validationKey: String, deviceID: String, expiry: Date) -> Bool {
        let stored = Stored(accessToken: accessToken,
                             validationKey: validationKey,
                             deviceID: deviceID,
                             expiry: expiry,
                             savedAt: Date())
        guard let data = try? JSONEncoder().encode(stored) else { return false }

        // Delete-then-add is the simplest correct upsert (avoids attribute-merge
        // surprises across iOS versions).
        SecItemDelete(baseQuery() as CFDictionary)

        var add = baseQuery()
        add[kSecValueData as String] = data
        // AfterFirstUnlock (NOT WhenUnlocked): the extension must read this in
        // the background, possibly while the screen is locked, after the user
        // has unlocked the device at least once since boot.
        add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlock
        let status = SecItemAdd(add as CFDictionary, nil)
        return status == errSecSuccess
    }

    /// Load the stored session, or nil if absent / unreadable.
    static func load() -> Stored? {
        var query = baseQuery()
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var out: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &out)
        guard status == errSecSuccess, let data = out as? Data else { return nil }
        return try? JSONDecoder().decode(Stored.self, from: data)
    }

    /// Delete the stored session (the "Delete saved WB session" button /
    /// sign-out).
    @discardableResult
    static func delete() -> Bool {
        let status = SecItemDelete(baseQuery() as CFDictionary)
        return status == errSecSuccess || status == errSecItemNotFound
    }

    /// True when a session is stored AND not past its expiry.
    static func isValid(now: Date = Date()) -> Bool {
        guard let s = load() else { return false }
        return s.expiry > now
    }

    /// The stored session, only when currently (locally) valid; else nil.
    static func validSession(now: Date = Date()) -> Stored? {
        guard let s = load(), s.expiry > now else { return nil }
        return s
    }

    /// The session as the JSON the bridge wants —
    /// {"access_token","validation_key","device_id"} for wgSetWBAuth /
    /// wgProbeWBCreds — only when currently valid; else nil.
    static func validSessionJSON(now: Date = Date()) -> String? {
        guard let s = validSession(now: now) else { return nil }
        return sessionJSON(from: s)
    }

    /// Serialize a Stored record into the bridge's session JSON.
    static func sessionJSON(from s: Stored) -> String {
        let obj: [String: String] = [
            "access_token": s.accessToken,
            "validation_key": s.validationKey,
            "device_id": s.deviceID,
        ]
        let data = (try? JSONSerialization.data(withJSONObject: obj)) ?? Data()
        return String(data: data, encoding: .utf8) ?? ""
    }

    // MARK: - JWT helpers

    /// Decode the payload of a JWT (second dot-separated segment, base64url)
    /// into a JSON object, or nil when malformed.
    static func jwtPayload(_ jwt: String) -> [String: Any]? {
        let segs = jwt.split(separator: ".")
        guard segs.count >= 2 else { return nil }
        var b64 = String(segs[1])
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        while b64.count % 4 != 0 { b64 += "=" }
        guard let data = Data(base64Encoded: b64) else { return nil }
        return (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
    }

    /// The `exp` claim of the access-token JWT (a WB session lives ~30 days),
    /// or nil when the token is not a parseable JWT.
    static func jwtExpiry(_ jwt: String) -> Date? {
        guard let p = jwtPayload(jwt), let exp = p["exp"] as? Double else { return nil }
        return Date(timeIntervalSince1970: exp)
    }

    /// True when sha256(validationKey) equals the access-token JWT's
    /// `validation_key` claim — the Swift mirror of the Go-side check
    /// (wbcreds.Session.Check, pkg/wbcreds), with the same semantics: a token
    /// without the claim passes (the server treats it the same way), a token
    /// that is not a JWT fails. The WBAuthWebView harvest uses it to keep a
    /// mid-rotation mix (an access token from one WB ID generation with a
    /// validation key from another) out of the Keychain — such a pair looks
    /// locally consistent but the API answers 401 to exactly that
    /// (user-caught 2026-10-22).
    static func validationKeyMatches(token: String, key: String) -> Bool {
        guard let claims = jwtPayload(token) else { return false }
        guard let want = claims["validation_key"] as? String else { return true }
        if want.isEmpty { return true }
        let sum = SHA256.hash(data: Data(key.utf8))
        let hex = sum.map { String(format: "%02x", $0) }.joined()
        return want.lowercased() == hex
    }

    /// The numeric WB user id from the JWT's `user` claim — Settings shows it
    /// as "logged in as", and the Callee ID must DIFFER from it (WB rejects a
    /// self-call with 400 "caller and callee must differ"). Nil when unknown.
    static func jwtUserID(_ jwt: String) -> String? {
        guard let p = jwtPayload(jwt) else { return nil }
        // The claim is a bare number (json.Number-ish): Int, Double, or a
        // String, depending on how the API encoded it.
        if let u = p["user"] as? Int { return String(u) }
        if let u = p["user"] as? Double { return String(format: "%.0f", u) }
        if let u = p["user"] as? String, !u.isEmpty { return u }
        if let u = p["sub"] as? Int { return String(u) }
        if let u = p["sub"] as? Double { return String(format: "%.0f", u) }
        if let u = p["sub"] as? String, !u.isEmpty { return u }
        return nil
    }

    private static func baseQuery() -> [String: Any] {
        var q: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        // Absent (not empty) when we aren't entitled to the group — see
        // `accessGroup`. An empty string here would NOT mean "default", it
        // would name a group nobody has.
        if let group = accessGroup {
            q[kSecAttrAccessGroup as String] = group
        }
        return q
    }
}

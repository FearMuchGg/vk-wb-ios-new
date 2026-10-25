// DirectMirror.swift
//
// The routing state the EXTENSION actually put in force, parked in the shared
// App Group so the app can still confirm a DIRECT switch when the provider
// channel is closed.
//
// 🚨 WHY THIS EXISTS. `setDirectMode` saves the profile, sends `set_direct:`,
// and then WAITS for the extension to say what the routes really are — because
// the profile only holds what was REQUESTED, and the two can disagree (build
// 310's finding). That answer arrives over `sendProviderMessage`, which is an
// entitlement: on a build re-signed by Sideloadly / eSign / Feather iOS refuses
// it outright ("process N is not entitled to establish IPC with plugins of type
// com.vkturnproxy.app"). The switch then never hears anything, lands on
// `.silent`, and — for the OFF direction — treats "unknown" as "possibly
// leaking" and RECONNECTS the whole tunnel to repair it. That is the user's
// report of 2026-10-25: turning DIRECT off reconnected the VPN, on a build
// whose tunnel was never in doubt.
//
// ⇒ The confirmation itself has to survive the refused channel, exactly as the
// counters do ([[StatsMirror]]). The extension writes what it applied after
// every settled apply; the app reads it only when the message round trips came
// back empty.
//
// 🚨 A FILE, NOT UserDefaults, and for the same reason as the stats mirror: the
// write happens inside an apply and the read happens seconds later in the OTHER
// process, so it must be visible the moment the write returns rather than when
// cfprefsd feels like flushing.
//
// 🚨 AND IT IS NEVER THE REQUESTED STATE. `direct` here is
// `DirectRouteSync.applied` — set only by a `setTunnelNetworkSettings` that both
// succeeded and left the TUN descriptor in place. A snapshot may therefore
// confirm an apply; it can never confirm an intent.
//
// Foundation only, and dependency-free on purpose: it is compiled into BOTH
// targets and exercised directly by `tools/swiftcheck`, which runs the real
// encode/decode rather than scanning the text of it.

import Foundation

/// The file name inside the shared container. Not a path: the container is
/// resolved per process by `AppGroup`, and a build signed by somebody else
/// answers a different one.
let directMirrorFileName = "direct-mirror.json"

/// What actually sits on disk.
struct DirectMirrorSnapshot: Codable, Equatable {
    /// Seconds since 1970. Deliberately not a `Date`: the stamp is what decides
    /// whether this snapshot answers the question that was ASKED, and it crosses
    /// a process boundary through JSON.
    let writtenAt: Double
    /// The routes the extension had in force when it settled — never what the
    /// profile asked for.
    let direct: Bool
}

enum DirectMirror {

    /// How far apart two clocks on the SAME device are allowed to read. Not a
    /// tolerance for drift — there is none across two processes — but for the
    /// fact that the app stamps its question and the extension stamps its answer
    /// from two different `Date()` calls microseconds apart.
    static let skew: TimeInterval = 1.0

    /// Where the snapshot lives inside `container`, or nil when this build has
    /// no usable App Group at all.
    static func fileURL(in container: URL?) -> URL? {
        container?.appendingPathComponent(directMirrorFileName)
    }

    /// Writes the routed state the extension just settled on. A build with no
    /// usable App Group writes nothing and says nothing: the caller is the
    /// extension's apply machine, which has a live tunnel to look after.
    ///
    /// `.atomic` so the app never decodes half a snapshot on a poll of its own.
    static func write(direct: Bool, into container: URL?, now: Date = Date()) {
        guard let url = fileURL(in: container) else { return }
        let snapshot = DirectMirrorSnapshot(writtenAt: now.timeIntervalSince1970, direct: direct)
        guard let data = try? JSONEncoder().encode(snapshot) else { return }
        try? data.write(to: url, options: .atomic)
    }

    /// The applied state, or nil when this snapshot does not ANSWER THE QUESTION
    /// THAT WAS ASKED: never written, unreadable, written BEFORE the app asked,
    /// from the future, or older than `maxAge`.
    ///
    /// 🚨 `notBefore` IS THE POINT, not the age limit. DIRECT is a state a user
    /// can sit in for hours, so an old snapshot is not stale — but one written
    /// before the request predates the apply entirely, and answering with it
    /// would report the PREVIOUS outcome as this one's.
    static func read(from container: URL?, notBefore: Date, now: Date = Date(),
                     maxAge: TimeInterval = 300) -> Bool? {
        guard let url = fileURL(in: container),
              let data = try? Data(contentsOf: url),
              let snapshot = try? JSONDecoder().decode(DirectMirrorSnapshot.self, from: data)
        else { return nil }
        let writtenAt = Date(timeIntervalSince1970: snapshot.writtenAt)
        guard writtenAt >= notBefore.addingTimeInterval(-skew) else { return nil }
        // A stamp in the FUTURE is a clock change, not an infinitely fresh
        // answer — the same rule the stats mirror applies.
        guard writtenAt <= now.addingTimeInterval(skew) else { return nil }
        guard now.timeIntervalSince(writtenAt) <= maxAge else { return nil }
        return snapshot.direct
    }

    /// Drops the snapshot. Called when the session ends, so a later switch can
    /// never read this tunnel's last routing state as its own answer.
    static func clear(from container: URL?) {
        guard let url = fileURL(in: container) else { return }
        try? FileManager.default.removeItem(at: url)
    }
}

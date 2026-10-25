// StatsMirror.swift
//
// A copy of the tunnel's statistics that the EXTENSION leaves in the shared
// App Group, so the app can still show live counters when the NE provider
// channel is closed.
//
// 🚨 WHY THIS EXISTS. The counters themselves are not shared state: they travel
// over `sendProviderMessage("get_stats")`, once every two seconds. That
// channel is an entitlement (com.apple.developer.networking.networkextension
// with the provider's own signature behind it), and on a build re-signed by a
// third party — Sideloadly, eSign, Feather — iOS refuses it outright
// ("process N is not entitled to establish IPC with plugins of type
// com.vkturnproxy.app"). The tunnel then runs perfectly while every box on the
// main screen shows "—" behind an orange banner, which reads as "the VPN is
// broken": that is what GitHub #7/#8 actually were.
//
// The App Group is the one channel that survives a re-signed build (AppGroup
// resolves which group the signature granted), so the extension mirrors the
// same JSON it would have answered with, and the app falls back to that copy
// when the channel stays silent.
//
// 🚨 A FILE, NOT UserDefaults. The mirror is written every two seconds and read
// by the OTHER process; a suite goes through cfprefsd, which flushes on its own
// schedule, so a just-written snapshot can be invisible across the boundary for
// a while — and this file's whole contract is "what the extension measured two
// seconds ago". An atomic file write in the shared container is visible to the
// other process the moment it returns.
//
// 🚨 AND THE MIRROR IS A FALLBACK, NEVER THE SOURCE OF TRUTH. It is killed with
// the tunnel when the tunnel stops, and every read checks the age of the
// snapshot: a session that died four hours ago must not paint "0 connections,
// 0 B" over a screen that has nothing to do with it. The caller therefore
// cannot accidentally use a corpse.
//
// Foundation only, and dependency-free on purpose: it is compiled into BOTH
// targets and exercised directly by `tools/swiftcheck`, which runs the real
// encode/decode rather than scanning the text of it.

import Foundation

/// The file name inside the shared container. Not a path: the container is
/// resolved per process by `AppGroup`, and a build signed by somebody else
/// answers a different one.
let statsMirrorFileName = "stats-mirror.json"

/// What actually sits on disk: the extension's own stats JSON verbatim (so the
/// app decodes it with the SAME `TunnelStats` decoder it uses for the IPC reply
/// — one shape, one decoder, no second schema to drift) plus the wall-clock
/// stamp that makes staleness decidable.
struct StatsMirrorSnapshot: Codable, Equatable {
    /// Seconds since 1970. Deliberately not a `Date`: the stamp crosses a
    /// process boundary through JSON, and a Double is what survives that
    /// without an encoder configuration nobody audits.
    let writtenAt: Double
    /// The stats JSON exactly as `backend.stats()` produced it.
    let json: String
}

enum StatsMirror {

    /// Where the snapshot lives inside `container`, or nil when this build has
    /// no usable App Group at all.
    static func fileURL(in container: URL?) -> URL? {
        container?.appendingPathComponent(statsMirrorFileName)
    }

    /// Writes the extension's stats JSON into the shared container. A build with
    /// no usable App Group writes nothing and says nothing: the caller is a
    /// timer on a tunnel that is otherwise fine, and this file has no channel of
    /// its own to complain through.
    ///
    /// `.atomic` so the reader never sees half a snapshot: it polls on its own
    /// clock and would decode the torn copy as "no mirror" — indistinguishable
    /// from a mirror that is genuinely absent.
    static func write(json: String, into container: URL?, now: Date = Date()) {
        guard let url = fileURL(in: container) else { return }
        let snapshot = StatsMirrorSnapshot(writtenAt: now.timeIntervalSince1970, json: json)
        guard let data = try? JSONEncoder().encode(snapshot) else { return }
        try? data.write(to: url, options: .atomic)
    }

    /// The mirrored stats JSON, or nil when there is no usable snapshot: never
    /// written, unreadable, or older than `maxAge`. The age check is the whole
    /// point of the stamp — a mirror left behind by a session that ended hours
    /// ago must read as "nothing", not as a measurement of the current one.
    static func read(from container: URL?, now: Date = Date(),
                     maxAge: TimeInterval = 10) -> String? {
        guard let url = fileURL(in: container),
              let data = try? Data(contentsOf: url),
              let snapshot = try? JSONDecoder().decode(StatsMirrorSnapshot.self, from: data)
        else { return nil }
        // A stamp in the FUTURE is a clock change, not a fresh snapshot: treat
        // it as unusable rather than as "infinitely fresh", which would let a
        // device whose clock was moved paint stale numbers for ever.
        let age = now.timeIntervalSince1970 - snapshot.writtenAt
        guard age >= 0, age <= maxAge else { return nil }
        return snapshot.json
    }

    /// Drops the snapshot. Called when a session ends, so the next screen never
    /// starts from the previous tunnel's last numbers while the new one comes up.
    static func clear(from container: URL?) {
        guard let url = fileURL(in: container) else { return }
        try? FileManager.default.removeItem(at: url)
    }
}

// CommandMirror.swift
//
// A small queue of commands the APP could not hand to the extension over the
// provider channel, parked in the shared App Group for the extension to pick up.
//
// 🚨 WHY THIS EXISTS. `sendProviderMessage` is the only way the app talks to the
// running extension, and it is an entitlement
// (com.apple.developer.networking.networkextension behind the provider's own
// signature). On a build re-signed by a third party — Sideloadly, eSign, Feather
// — iOS refuses it outright ("process N is not entitled to establish IPC with
// plugins of type com.vkturnproxy.app"). The same defect already cost the
// counters their values ([[StatsMirror]]) and the DIRECT switch its confirmation
// ([[DirectMirror]]); both were fixed by parking the ANSWER in the App Group.
// This file is the other direction: three commands that CHANGE something in the
// running tunnel used to be lost in exactly the same way, and losing them is not
// cosmetic —
//
//   • `solve_captcha:<answer>` — the captcha the user just solved mid-session
//     never reached the proxy, which then sits in VK's limit until the tunnel is
//     reconnected. The pre-bootstrap captcha is unaffected (it resolves through a
//     continuation inside the app process, not through the channel), which is why
//     this one looks intermittent rather than broken.
//   • `set_uplink_pace:<kib>,<burst>` — the pacer keeps the value it was STARTED
//     with, so the switch shows one rate while the tunnel runs another.
//   • `set_memstats_fast:<0|1>` — a diagnostics switch that silently does
//     nothing until the next connect.
//
// 🚨 IT IS A FALLBACK, NEVER A SECOND PATH. The app writes here only when the
// channel REFUSED the message (threw, or answered something other than "ok"), so
// a healthy build never puts anything in this file and the two delivery paths
// cannot disagree.
//
// 🚨 A FILE, NOT UserDefaults: the app writes and the OTHER process reads,
// seconds later. A suite goes through cfprefsd, which flushes on its own
// schedule — the same reason the other two mirrors are files.
//
// 🚨 A STALE QUEUE IS DROPPED, NOT APPLIED. Every entry carries the wall clock of
// the write; a queue older than `maxAge` is discarded by the reader. A pace or a
// diagnostics switch from another session is a harmless repeat, but a CAPTCHA
// ANSWER is not something to feed the proxy twenty minutes later.
//
// Foundation only, and dependency-free on purpose: it is compiled into BOTH
// targets and exercised directly by `tools/swiftcheck`, which runs the real
// encode/decode rather than scanning the text of it.

import Foundation

/// The file name inside the shared container. Not a path: the container is
/// resolved per process by `AppGroup`, and a build signed by somebody else
/// answers a different one.
let commandMirrorFileName = "command-mirror.json"

/// What actually sits on disk: the pending commands in the order they were
/// written, plus the stamp that makes a stale queue decidable.
struct CommandMirrorSnapshot: Codable, Equatable {
    /// Seconds since 1970 — a Double, so it survives the JSON hop between the
    /// two processes without an encoder configuration nobody audits.
    let writtenAt: Double
    /// The command payloads verbatim, in the wire shape the provider already
    /// parses (`solve_captcha:<answer>`, `set_uplink_pace:<kib>,<burst>`,
    /// `set_memstats_fast:<0|1>`) — one parser on the receiving side, no second
    /// spelling of a message to drift.
    let commands: [String]
}

enum CommandMirror {

    /// How many commands a queue may hold. The app writes at most one entry per
    /// user action, but the writer does not get to assume the reader is alive:
    /// with the extension wedged, an unbounded list would grow for as long as
    /// the user keeps flipping switches.
    static let maxCommands = 8

    /// How old a queue may be and still be applied. Two minutes is generous for
    /// a two-second drain and far too short for an answer that has already
    /// expired at VK.
    static let maxAge: TimeInterval = 120

    /// Where the queue lives inside `container`, or nil when this build has no
    /// usable App Group at all.
    static func fileURL(in container: URL?) -> URL? {
        container?.appendingPathComponent(commandMirrorFileName)
    }

    /// Appends a command for the extension to pick up. A build with no usable
    /// App Group writes nothing and says nothing: the caller has already failed
    /// to deliver over the channel and has no third path to complain through.
    ///
    /// `.atomic` so the reader never decodes half a queue — it deletes the file
    /// it just read, and a torn read would be indistinguishable from "no
    /// commands" while dropping real ones.
    static func enqueue(_ command: String, into container: URL?, now: Date = Date()) {
        guard let url = fileURL(in: container) else { return }
        var commands = freshCommands(at: url, now: now)
        // 🚨 The retry loop re-sends the SAME values on a timer; recording them
        // once keeps a refused channel from filling the queue with copies of a
        // pace the extension is about to apply anyway.
        if commands.last != command { commands.append(command) }
        if commands.count > maxCommands {
            commands.removeFirst(commands.count - maxCommands)
        }
        let snapshot = CommandMirrorSnapshot(writtenAt: now.timeIntervalSince1970,
                                             commands: commands)
        guard let data = try? JSONEncoder().encode(snapshot) else { return }
        try? data.write(to: url, options: .atomic)
    }

    /// Hands over every pending command and DROPS THEM: this is a queue, and the
    /// reader is the only consumer. A stale queue is dropped without being
    /// returned — see the header.
    static func drain(from container: URL?, now: Date = Date()) -> [String] {
        guard let url = fileURL(in: container) else { return [] }
        let commands = freshCommands(at: url, now: now)
        try? FileManager.default.removeItem(at: url)
        return commands
    }

    /// Drops the queue. Called when a session ends, so a command meant for the
    /// tunnel that just died is never applied to the next one.
    static func clear(from container: URL?) {
        guard let url = fileURL(in: container) else { return }
        try? FileManager.default.removeItem(at: url)
    }

    /// The queue on disk, or [] when it is absent, unreadable, from the future
    /// (a clock change, not an infinitely fresh queue) or too old.
    private static func freshCommands(at url: URL, now: Date) -> [String] {
        guard let data = try? Data(contentsOf: url),
              let snapshot = try? JSONDecoder().decode(CommandMirrorSnapshot.self, from: data)
        else { return [] }
        let age = now.timeIntervalSince1970 - snapshot.writtenAt
        guard age >= 0, age <= maxAge else { return [] }
        return snapshot.commands
    }
}

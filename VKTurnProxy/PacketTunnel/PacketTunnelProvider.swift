import NetworkExtension
import Network
import os.log

class PacketTunnelProvider: NEPacketTunnelProvider {

    /// The running tunnel, if any. The kind travels with the handle (stage 5,
    /// variant B): every per-handle bridge call goes through TunnelBackend, so
    /// a csqtt handle can never be handed to a wg* export or the reverse.
    ///
    /// 🚨 Read and written from several queues — the start work on the
    /// userInitiated queue, stopTunnel, wake, the path-monitor queue, the
    /// app-message handler — so the storage sits behind a lock and every
    /// access goes through this property (the same data-race class one layer
    /// above the bridge's, found by the review of 2026-09-06). A reader may
    /// still hold a backend stopTunnel has just turned off: the Go side
    /// answers a deleted handle with a no-op, by design.
    private let backendLock = NSLock()
    private var _backend: TunnelBackend?
    private var backend: TunnelBackend? {
        get {
            backendLock.lock()
            defer { backendLock.unlock() }
            return _backend
        }
        set {
            backendLock.lock()
            _backend = newValue
            backendLock.unlock()
        }
    }

    /// Clears the backend only if it is still the one the caller owns: a
    /// failure branch of a start that runs after stopTunnel already cleared
    /// it (the bridge's -7, a bootstrap wait woken by the stop) must not clear
    /// a backend a LATER start installed. One comparison under the lock.
    private func clearBackend(_ owned: TunnelBackend) {
        backendLock.lock()
        if _backend == owned { _backend = nil }
        backendLock.unlock()
    }
    private let log = OSLog(subsystem: "com.vkturnproxy.tunnel", category: "PacketTunnel")

    // The inputs the tunnel settings were built from, kept so DIRECT mode
    // (issue #72) can re-apply them mid-session without a reconnect.
    private var lastSettingsAddress = ""
    private var lastSettingsDNS = ""
    private var lastSettingsMTU = ""
    private var lastSettingsRemote = "10.0.0.1"
    /// The TUN fd handed to Go at attach. 🚨 KEEP LOGGING IT ACROSS EVERY
    /// re-apply: the whole feature rests on iOS keeping the same descriptor, so
    /// if it ever moves, wireguard-go is holding a dead one and the tunnel is
    /// finished in silence. Measured stable across seven applies on 2026-08-17.
    private var attachedTunFd: Int32 = -1
    /// The utun INTERFACE the attached descriptor named at attach (`utunN`).
    /// 🚨 This, not the descriptor NUMBER, is what a re-apply must be checked
    /// against: the bridge dup(2)s the descriptor it is given, and a dup is
    /// the same utun under another number — on 2026-09-06 the csqtt attach
    /// dup'd fd 6 to fd 5, the lowest-fd scan then answered 5, and a healthy
    /// DIRECT switch was reported as "the TUN fd moved" and the tunnel torn
    /// down. The native path had escaped only because its dup happened to
    /// land ABOVE the original.
    private var attachedTunName = ""
    private var protoObservation: NSKeyValueObservation?

    // NWPathMonitor: passively logs every meaningful network state change so
    // we can correlate "can't assign requested address" / mass-reconnect
    // events with the underlying iOS network reality (DHCP renewal, WiFi
    // handoff, cellular handover, interface flap, etc.). Without this, the
    // Go log only shows the consequence ("socket dead") but not the cause
    // ("interface bounced").
    // 🚨 The monitor's slot sits behind backendLock like the watchdog slots:
    // stopTunnel (the provider's thread) and failStart (the failing start's
    // thread) may both stop it, and a plain stored reference written from two
    // threads is an ARC race — ThreadSanitizer flagged it and the user's stand
    // died with an ARC abort on build 384's first cut. Reached ONLY through
    // swapPathMonitor: the reference is taken out under the lock, cancelled
    // outside it.
    private var _pathMonitor: NWPathMonitor?
    private let pathMonitorQueue = DispatchQueue(label: "com.vkturnproxy.tunnel.pathmonitor")

    // The stats mirror — the panel of counters as the APP can find it even when
    // `sendProviderMessage` is refused. On a build re-signed by a third party
    // (Sideloadly / eSign / Feather) iOS denies the NE provider channel
    // outright, and every counter then sits at "—" behind a banner while the
    // tunnel itself is perfectly up (GitHub #7/#8). The App Group is the one
    // channel such a build still has, so the same JSON `get_stats` would have
    // answered with is left there on a timer, and the app falls back to it.
    //
    // 🚨 Swapped under backendLock like the watchdog slots, for the same reason
    // (stopTunnel and failStart may both stop it from different threads), and
    // reached ONLY through swapWatchdog — so it is not a third timer.resume()
    // site: the local is called `mirror`, and the install is swapWatchdog's.
    private var _statsMirrorTimer: DispatchSourceTimer?

    /// Installs `monitor` in the slot (nil clears it) and cancels whatever the
    /// slot held — unless the stop has run, in which case the incoming monitor
    /// is cancelled and the slot stays empty. swapWatchdog's shape.
    private func swapPathMonitor(_ monitor: NWPathMonitor?) {
        backendLock.lock()
        let displaced = _pathMonitor
        let stopped = _stopRequested
        _pathMonitor = stopped ? nil : monitor
        backendLock.unlock()
        displaced?.cancel()
        if stopped { monitor?.cancel() }
    }
    // 🚨 The three path-state fields below (lastPathDescription,
    // lastPathEssentialIdentity, currentWiFiSSID) are read and written on
    // pathMonitorQueue ONLY: the monitor delivers there, the SSID-fetch
    // callback hops back there before it stores, and stopPathMonitoring
    // clears them there. Not behind a lock — one owner queue is the simpler
    // rule, and the handler already assumes it.
    private var lastPathDescription: String?
    // Essential identity = status + iface + ssid + unsatisfiedReason. Excludes
    // flag-only attributes (dns/expensive/constrained/v4/v6) that iOS toggles
    // without an actual network change. Used by pathUpdateHandler to gate the
    // wgPathChanged/wgPathInTransition bridge call: log + pathstats snapshot
    // still fire on flag-only flips for diagnostic visibility, but the
    // bridge (which marks slots saturated for 12m) is skipped because no
    // real path change happened.
    //
    // Empirical motivation — vpn.wifi-lte-wifi.2.log 2026-05-15 16:36:
    //   16:36:22.811  satisfied iface=wifi [v4,ssid="..."]      ← no DNS yet
    //   16:36:26.057  satisfied iface=wifi [v4,dns,ssid="..."]  ← DNS came up
    // Without this guard, the second event triggered MarkInUseSlots → 5 slots
    // saturated for 10m30s + cascade detection extending pause to 30s. No
    // conn died and no pool acquire was blocked (conns were happy), but pool
    // capacity was wasted for a phantom event.
    private var lastPathEssentialIdentity: String?
    // Cached SSID of the current WiFi network. Refreshed asynchronously
    // on every wifi-iface path event via NEHotspotNetwork.fetchCurrent
    // (see startPathMonitoring). Cleared when iface switches off wifi.
    // Non-nil → describePath includes ssid="..." in the [PathMonitor]
    // log line. nil → either not on wifi, or fetchCurrent returned nil
    // (which can happen if iOS denies the API for our context — e.g.
    // missing entitlement, or extension lifecycle quirks).
    private var currentWiFiSSID: String?

    /// Raised by stopTunnel, under backendLock, BEFORE it clears anything or
    /// turns the backend off. It means the stop has BEGUN — nothing about what
    /// its teardown has done yet. Three readers:
    /// - failStart: a start's failure branch tells "the stop cut me off" from a
    ///   failure of its own — for the log line and the completion's error only;
    ///   the teardown runs regardless. The bridge cannot say it for us: a stop
    ///   during the bootstrap wait (the common window — seconds to minutes with
    ///   a captcha) answers -1, a csqtt attach -1 or -2, a native attach -7,
    ///   depending on where the stop landed; the flag is one rule for all.
    /// - swapWatchdog / swapPathMonitor: an install AFTER the stop is cancelled
    ///   instead of kept — a start that outlives the stop by milliseconds would
    ///   otherwise leave a resumed timer or a live monitor on a dead tunnel for
    ///   the life of the process.
    /// startTunnel lowers it first thing (a provider instance serves one session;
    /// the reset costs nothing if that ever changes).
    private var _stopRequested = false
    private var stopRequested: Bool {
        backendLock.lock()
        defer { backendLock.unlock() }
        return _stopRequested
    }

    // The two watchdog timers — VKAuth's cookie-rejection poll and csqtt's
    // terminal-error poll. 🚨 EACH SLOT IS TOUCHED FROM THREE CONTEXTS: installed
    // by the start (the bootstrap wait's userInitiated queue for VKAuth, the
    // setTunnelNetworkSettings completion — NE's own queue, not main — for
    // csqtt), cleared by the timer's own handler on the utility queue, and
    // cleared by stopTunnel on the provider's thread. A plain stored property
    // there is the data race the review of 2026-09-06 found one layer below
    // (the bridge) and §65 of 2026-09-07 left here. The slots sit behind
    // backendLock and are reached ONLY through swapWatchdog; a start INSTALLS
    // its timer before it RESUMES it, so a stop that lands between the two
    // cancels the new timer instead of missing it (a cancelled suspended
    // source may still be resumed — that is how it is released; a suspended
    // source may never be dropped), and an install after the stop is refused
    // by the flag above.
    private var _authErrorTimer: DispatchSourceTimer?
    private var _csqttWatchdog: DispatchSourceTimer?

    /// Installs `timer` in the slot (nil clears it) and cancels whatever the
    /// slot held — unless the stop has run, in which case the incoming timer
    /// is cancelled and the slot stays empty. One critical section around the
    /// slot and the flag; the cancels happen after it — a cancel needs no lock.
    private func swapWatchdog(_ slot: ReferenceWritableKeyPath<PacketTunnelProvider, DispatchSourceTimer?>,
                              _ timer: DispatchSourceTimer?) {
        backendLock.lock()
        let displaced = self[keyPath: slot]
        let stopped = _stopRequested
        self[keyPath: slot] = stopped ? nil : timer
        backendLock.unlock()
        displaced?.cancel()
        if stopped { timer?.cancel() }
    }

    private func logMsg(_ msg: String) {
        os_log("%{public}s", log: log, type: .default, msg)
        NSLog("[PacketTunnel] %@", msg)
        SharedLogger.shared.log("[Tunnel] \(msg)")
    }

    // Shared-state key for the TURN server IP the Go proxy is currently
    // running on. Written by this extension whenever it queries the IP via
    // wgGetTURNServerIP, read by TunnelManager on each connect() to set
    // NEVPNProtocol.serverAddress. Making serverAddress match the actual
    // TURN relay IP puts that address on Apple's always-excluded list,
    // which is the only documented way to keep TURN UDP outside the
    // tunnel when includeAllNetworks=true (Step 4 switches to that mode).
    //
    // Before Step 4 this is belt-and-suspenders: the excludedRoutes
    // machinery still carries TURN IP, so current builds behave the same
    // whether serverAddress matches or not. After Step 4, excludedRoutes
    // is ignored and serverAddress becomes the only mechanism.
    // 🚨 NOT the literal group id: a re-signed build is granted groups of its
    // own signer, and asking for ours answers an EMPTY defaults store rather
    // than nil — so the extension would report "no saved TURN IP" and the app
    // would forget serverAddress between connects. `AppGroup` resolves the
    // group this build actually has from its own signature; both processes run
    // the same resolver, which is what keeps them in the same container.
    private static let turnServerIPKey = "lastTurnServerIP"

    private func persistTurnServerIP(_ ip: String) {
        guard !ip.isEmpty else { return }
        guard let shared = AppGroup.defaults() else {
            logMsg("persistTurnServerIP: UserDefaults(suiteName:) returned nil — AppGroup misconfigured?")
            return
        }
        if shared.string(forKey: Self.turnServerIPKey) != ip {
            shared.set(ip, forKey: Self.turnServerIPKey)
            logMsg("persistTurnServerIP: saved \(ip) to AppGroup for next connect()'s serverAddress")
        }
    }

    // VKAuth/WBAuth: shared-state key the extension writes (with the rejection
    // reason) just before self-stopping, so the main app can show WHY on the next
    // .disconnected transition even if it wasn't polling stats at the time.
    // One key per mode — the app clears/publishes the one its connect removed.
    private static let authErrorKey = "vkauth_error"
    private static let wbAuthErrorKey = "wbauth_error"

    private func persistAuthError(_ msg: String, key: String) {
        guard let shared = AppGroup.defaults() else { return }
        shared.set(msg, forKey: key)
    }

    // WHY a start failed, put where the app can certainly read it.
    //
    // 🚨 THE ERROR OBJECT IS NOT THAT PLACE. Make `VPNError` a `CustomNSError`
    // with a distinct code per case (2026-10-24, first attempt), and the user's
    // next report was the SAME "(PacketTunnel VPNError error 0)" — code 0, which
    // is precisely the value a plain Swift enum bridges to. Whatever iOS hands
    // the app through `fetchLastDisconnectError`/the start's completion is
    // therefore not the value this file built: the boundary reconstructs an
    // error of its own, and our `errorUserInfo` does not survive the trip.
    //
    // So the words go into the App Group — the one channel the two processes
    // share by construction — before the start completes on its error. The app
    // prefers them to anything iOS hands back, and names them as the extension's
    // own record so a stale binary (which writes nothing) is distinguishable
    // from a reason the extension chose not to give.
    private static let startFailureKey = "tunnel_start_failure"

    private func persistStartFailure(_ error: Error) {
        guard let shared = AppGroup.defaults() else { return }
        let ns = error as NSError
        shared.set([
            "at": Date().timeIntervalSince1970,
            "domain": ns.domain,
            "code": ns.code,
            "text": error.localizedDescription,
        ], forKey: Self.startFailureKey)
        logMsg("start failure for the app: \(ns.domain) \(ns.code) — \(error.localizedDescription)")
    }

    /// Drops any earlier reason. Every start begins here, so a reason can only
    /// ever describe the start that is failing right now — the app must never
    /// caption a fresh attempt with the previous one's cause.
    static func clearStartFailure() {
        AppGroup.defaults()?.removeObject(forKey: startFailureKey)
    }

    // Starts the background session-rejection watchdog (cookie and WB modes).
    // Every 20s it asks Go for the fatal-auth message (wgGetAuthError returns
    // the WB fatal first when WB mode is on, else the cookie one); on a
    // non-empty value it stops the tunnel with a clear error
    // (cancelTunnelWithError) — the app surfaces the reason via the App Group
    // key + stats auth_error.
    //
    // Which key and which wording belong to the provider's mode, not to the
    // call: the watchdog owns ONE timer (the slots' swapWatchdog), so a
    // parameter here would let a second caller start it for the other mode
    // while the first is live. `authErrorIsWB` is set once per startTunnel.
    private var authErrorIsWB = false

    private func startAuthErrorWatchdog() {
        let wb = self.authErrorIsWB
        let key = wb ? Self.wbAuthErrorKey : Self.authErrorKey
        let timer = DispatchSource.makeTimerSource(queue: DispatchQueue.global(qos: .utility))
        timer.schedule(deadline: .now() + 20, repeating: 20)
        timer.setEventHandler { [weak self] in
            guard let self = self else { return }
            guard let cptr = wgGetAuthError() else { return }
            let msg = String(cString: cptr)
            free(UnsafeMutableRawPointer(mutating: cptr))
            guard !msg.isEmpty else { return }
            self.logMsg("\(wb ? "WBAuth" : "VKAuth"): session rejected in background (\(msg)) — stopping tunnel")
            self.persistAuthError(msg, key: key)
            self.stopAuthErrorWatchdog()
            let err = NSError(domain: "VKTurnProxy", code: 1, userInfo: [
                NSLocalizedDescriptionKey: wb
                    ? "WB session rejected or expired. Re-login in Settings."
                    : "VK session rejected or expired. Re-login in Settings."
            ])
            self.cancelTunnelWithError(err)
        }
        // Install, THEN resume — see the slots' comment.
        swapWatchdog(\._authErrorTimer, timer)
        timer.resume()
        logMsg("\(wb ? "WBAuth" : "VKAuth"): started background session-rejection watchdog (20s)")
    }

    private func stopAuthErrorWatchdog() {
        swapWatchdog(\._authErrorTimer, nil)
    }

    // csqtt: a terminal failure after start (the server DENIED the session, a
    // captcha on a re-mint) stops the client inside Go; nobody in the app is
    // guaranteed to be polling stats at that moment, so the extension asks
    // every 5 s and stops the tunnel itself with the reason.
    private func startCsqttWatchdog(_ backend: TunnelBackend) {
        let timer = DispatchSource.makeTimerSource(queue: DispatchQueue.global(qos: .utility))
        timer.schedule(deadline: .now() + 5, repeating: 5)
        timer.setEventHandler { [weak self] in
            guard let self = self else { return }
            let msg = backend.terminalError()
            guard !msg.isEmpty else { return }
            self.logMsg("csqtt: terminal failure (\(msg)) — stopping tunnel")
            self.stopCsqttWatchdog()
            self.cancelTunnelWithError(Self.csqttStopError(msg))
        }
        // Install, THEN resume — see the slots' comment.
        swapWatchdog(\._csqttWatchdog, timer)
        timer.resume()
    }

    private func stopCsqttWatchdog() {
        swapWatchdog(\._csqttWatchdog, nil)
    }

    // Keeps a fresh copy of the counters in the App Group while the tunnel is
    // up, for the app to read when its own channel to this process is refused.
    //
    // 🚨 WHY A TIMER AND NOT THE MESSAGE HANDLER. Writing on `get_stats` would
    // only ever run for an app whose channel WORKS — the very case that does
    // not need the mirror. The refused case sends nothing at all, so the copy
    // has to be produced by this side, on its own clock, whether or not anyone
    // asks. Two seconds matches the app's poll, so a fallback read is at most
    // one poll stale.
    //
    // 🚨 The timer is a DIFFERENT local name from the two watchdogs on purpose:
    // `timer.resume()` is pinned at exactly two call sites in this file (the
    // watchdogs' install-then-resume rule), and this one must not read as a
    // third. It is installed through the same swapWatchdog, so a stop that
    // lands before the install still refuses it.
    private func startStatsMirror(_ backend: TunnelBackend) {
        let mirror = DispatchSource.makeTimerSource(queue: DispatchQueue.global(qos: .utility))
        mirror.schedule(deadline: .now() + 2, repeating: 2)
        mirror.setEventHandler { [weak self] in
            guard let self = self else { return }
            // Read through the locked property: stopTunnel may have taken this
            // backend out from under the timer, and a stopped handle answers ""
            // (the Go side treats a deleted handle as a no-op) — which the
            // mirror must not record as a genuine all-zero measurement.
            guard let live = self.backend, live == backend, !self.stopRequested else { return }
            self.drainCommandMirror()
            // `{}` is what the Go side answers a handle it no longer knows
            // (wgGetStats: !ok → "{}"), and it decodes to nothing the app can
            // use — so it is not a measurement and is not written.
            guard let json = live.stats(), !json.isEmpty, json != "{}" else { return }
            StatsMirror.write(json: json, into: AppGroup.containerURL)
        }
        swapWatchdog(\._statsMirrorTimer, mirror)
        mirror.resume()
    }

    /// Stops the mirror and drops the snapshot: a dead session's numbers must
    /// never caption the next screen. The clear is unconditional — the app may
    /// be reading the mirror from a session that is already gone.
    private func stopStatsMirror() {
        swapWatchdog(\._statsMirrorTimer, nil)
        StatsMirror.clear(from: AppGroup.containerURL)
        // A command meant for the tunnel that just died must never be applied
        // to the next one — a stale captcha answer especially.
        CommandMirror.clear(from: AppGroup.containerURL)
    }

    /// Applies whatever the app parked in the App Group because the provider
    /// channel refused it, and drops the queue. Runs on the mirror's tick, for
    /// the same reason the counters are mirrored there: on a build re-signed by
    /// a third party the channel does not answer at all, so the commands have to
    /// be collected on THIS side's clock rather than on a message that never
    /// arrives.
    ///
    /// 🚨 It goes through the same `applyControlCommand` the channel handler
    /// uses — one parser, one set of validations, two deliveries. A second
    /// implementation here would let a mirrored pace be accepted where the
    /// message version fails closed.
    private func drainCommandMirror() {
        for command in CommandMirror.drain(from: AppGroup.containerURL) {
            guard let reply = applyControlCommand(command) else {
                logMsg("command mirror: 🚨 unknown command dropped (\(command.prefix(40)))")
                continue
            }
            logMsg("command mirror: applied \(command.prefix(40)) → \(reply)")
        }
    }

    /// The three commands that CHANGE something in a running tunnel and used to
    /// be lost when the channel refused them: the captcha answer the user just
    /// solved, the uplink pacer's pair, and the memstats diagnostics switch.
    ///
    /// Returns the reply the channel would have given ("ok", or "bad" for a
    /// malformed pace), or nil when the message is not one of these — the caller
    /// keeps its own branches for the rest.
    private func applyControlCommand(_ msg: String) -> String? {
        // 🚨 PARSE STRICTLY AND FAIL CLOSED. A malformed pace must leave the
        // tunnel as it is rather than pace it at some fraction of the intended
        // rate: a bucket at 1 KiB/s looks like a setting the user chose and
        // throttles the uplink to nothing. Both deliveries — this channel and
        // the App-Group queue — come through HERE, so neither can drift.
        if msg.hasPrefix("set_uplink_pace:") {
            let parts = msg.dropFirst("set_uplink_pace:".count).split(separator: ",")
            guard parts.count == 2,
                  let kib = Int(parts[0]), let burst = Int(parts[1]),
                  kib >= 0, burst >= 0 else {
                logMsg("control: 🚨 malformed uplink pace ignored")
                return "bad"
            }
            logMsg("control: uplink pace = \(kib) KiB/s per allocation, burst \(burst) KiB")
            wgSetUplinkPace(Int32(kib), Int32(burst))
            return "ok"
        }
        if msg.hasPrefix("solve_captcha:") {
            let answer = String(msg.dropFirst("solve_captcha:".count))
            logMsg("control: captcha answer applied (\(answer.count) chars)")
            backend?.solveCaptcha(answer)
            return "ok"
        }
        if msg.hasPrefix("set_memstats_fast:") {
            // Settings › Advanced › Diagnostics, mid-session: a reconnect would
            // re-ramp 30 connections over ~107 s and measure the ramp instead of
            // what was being measured. Process-global in Go, so no handle.
            let on = msg.hasSuffix("1")
            logMsg("control: memstats fast ticks = \(on)")
            wgSetMemstatsFastTicks(on ? 1 : 0)
            return "ok"
        }
        return nil
    }

    /// A csqtt stop reason as iOS carries it to the app: an NSError with the
    /// text IN userInfo, exactly like the cookie watchdog's. A Swift error's
    /// `errorDescription` is computed on access and does not cross the
    /// process boundary — the app's fetchLastDisconnectError would read a bare
    /// "(PacketTunnel.VPNError error N)" instead of the reason.
    static func csqttStopError(_ reason: String) -> NSError {
        NSError(domain: "VKTurnProxy", code: 2, userInfo: [NSLocalizedDescriptionKey: "csqtt: \(reason)"])
    }

    /// The start's outcome when stopTunnel ran before the start finished. Not
    /// a backend failure: the completion iOS is still owed names the stop, in
    /// the same NSError shape as the two watchdog reasons (the text in
    /// userInfo crosses to the app; a Swift LocalizedError's does not).
    static func stoppedDuringStartError() -> NSError {
        NSError(domain: "VKTurnProxy", code: 3, userInfo: [
            NSLocalizedDescriptionKey: "The tunnel was stopped while it was starting."
        ])
    }

    /// Every failure branch of the start after the backend exists ends here.
    /// The stop flag decides only what is SAID — the log line and the error the
    /// completion carries (the stop's, whatever code the bridge answered; see
    /// `_stopRequested`) — never what is DONE: the teardown below runs in full
    /// either way, every step idempotent and shared with stopTunnel's (the
    /// watchdog and the monitor swap under the lock, turnOff is a no-op on a
    /// handle the other side already took, clearBackend a check-and-set).
    /// 🚨 The flag means the stop has BEGUN, not that its teardown ran: the
    /// first cut of build 384 skipped turnOff here on the flag, stopTunnel
    /// then read a backend this clear had already emptied, and NOBODY turned
    /// the Go tunnel off (the user's review, 2026-09-14). Hence turnOff BEFORE
    /// clearBackend: whoever finds the slot empty may rely on the tunnel being
    /// off. The start's completion may reach iOS before the stop's; each is
    /// called exactly once. On a real failure this also stops the VKAuth
    /// watchdog and the path monitor, which every post-ready failure had left
    /// running (the review of 2026-09-14).
    private func failStart(_ backend: TunnelBackend, at stage: String, line: String, error: Error,
                           _ completionHandler: (Error?) -> Void) {
        let stopped = stopRequested
        logMsg(stopped ? "\(stage): the tunnel was stopped during the start — tearing down whatever stopTunnel has not yet" : line)
        // The reason goes to the App Group BEFORE the completion: the app reads
        // it at the .disconnected transition that follows, and the error object
        // it is also handed does not carry our words across (see
        // persistStartFailure). A stop is not a failure — it answers with its own
        // NSError and must not leave a stale reason behind for the next start.
        if stopped {
            Self.clearStartFailure()
        } else {
            persistStartFailure(error)
        }
        stopAuthErrorWatchdog()
        stopPathMonitoring()
        // A failed start leaves no tunnel behind, so it must leave no counters
        // behind either: the mirror is dropped here for the same reason the
        // path monitor is — the app reads it without knowing which start it
        // came from.
        stopStatsMirror()
        // …and no routing verdict either: a routing state left by a session that
        // never came up would answer the next switch with something this tunnel
        // never applied.
        DirectMirror.clear(from: AppGroup.containerURL)
        backend.turnOff()
        clearBackend(backend)
        completionHandler(stopped ? Self.stoppedDuringStartError() : error)
    }

    // MARK: - Tunnel Lifecycle

    override func startTunnel(options: [String : NSObject]?, completionHandler: @escaping (Error?) -> Void) {

        // Log the extension's CFBundleVersion ($(CURRENT_PROJECT_VERSION)
        // from project.yml) on every tunnel start so post-mortem log
        // analysis can verify which binary the system actually loaded.
        // Rationale: 2026-05-10 incident where stale xcframework caused
        // the Swift side to look up-to-date while the Go side carried
        // old code; without per-process version logging the divergence
        // wasn't obvious until grep'ing source vs running binary
        // behavior.
        let build = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "?"
        logMsg("startTunnel called (build \(build))")
        // A reason belongs to the start that wrote it — never to the next one.
        Self.clearStartFailure()
        backendLock.lock()
        _stopRequested = false
        backendLock.unlock()
        startPathMonitoring()

        // Set Go timezone BEFORE wgSetLogFilePath so the first Go log line
        // ("wgSetLogFilePath: ...") gets a local-time timestamp. Reversed
        // order leaves the first line stamped in UTC (and any other Go
        // logs that fire between the two calls).
        wgSetTimezoneOffset(Int32(TimeZone.current.secondsFromGMT()))

        // Configure Go log file path so Go logs also go to the shared file
        if let path = SharedLogger.shared.logFilePath {
            path.withCString { ptr in
                wgSetLogFilePath(UnsafeMutablePointer(mutating: ptr))
            }
            logMsg("Go log file path set: \(path)")
        }

        guard let config = (protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration else {
            logMsg("ERROR: no provider configuration")
            persistStartFailure(VPNError.noConfiguration)
            completionHandler(VPNError.noConfiguration)
            return
        }

        guard let wgConfig = config["wg_config"] as? String,
              let proxyConfigJSON = config["proxy_config"] as? String else {
            logMsg("ERROR: missing wg_config or proxy_config")
            persistStartFailure(VPNError.invalidConfiguration)
            completionHandler(VPNError.invalidConfiguration)
            return
        }

        let tunnelAddress = config["tunnel_address"] as? String ?? "192.168.102.3/24"
        let dnsServers = config["dns_servers"] as? String ?? "1.1.1.1"
        // Clamped, not trusted: this arrives from UserDefaults, which an
        // imported backup writes — the same trust boundary that made
        // tunnelAddress and allowedIPs guarded values (build 172).
        let mtu = String(TunnelMTU.resolve(
            TunnelMTU.clamp(Int(config["mtu"] as? String ?? "") ?? TunnelMTU.standard)))
        /// The user set the MTU by hand, so it outranks the WRAP-A server's own.
        let mtuExplicit = (config["mtu_explicit"] as? Bool) ?? false
        // WRAP-A (amurcanov interop): the server provisions WireGuard via
        // GETCONF during bootstrap; when set, we fetch the minted config below
        // (wgWaitWrapAProvision) and override wg_config + address/dns/mtu — the
        // user entered none of those.
        let isWrapA = (config["use_wrap_a"] as? Bool) ?? false
        // csqtt (stage 5): no WireGuard at all — the server hands out the
        // tunnel IP and DNS (csqttProvision) and the bridge pumps raw IP
        // packets; wg_config is a placeholder on this path, like WRAP-A's.
        let isCSQTT = (config["use_csqtt"] as? Bool) ?? false

        logMsg("tunnelAddress=\(tunnelAddress) dns=\(dnsServers) mtu=\(mtu)\(mtuExplicit ? " (user-set)" : "")")
        // The config carries secrets (csqtt's password, WRAP-A's, the wrap key,
        // the seeded TURN password). ProxyConfigRedaction masks them by KEY —
        // never by a pattern over the text: build 355's regex stopped at the
        // \" of a password with a quote in it and logged the rest.
        logMsg("proxyConfig=\(ProxyConfigRedaction.redacted(proxyConfigJSON))")

        // 🚧 DIAGNOSTIC (issue #72). Watch the PROFILE, not just our own
        // messages: Apple's DTS answer on changing NEVPNProtocol properties
        // mid-session (forums/thread/749321) is "save them and observe
        // protocolConfiguration with KVO; they should come into effect
        // promptly". Whether the extension is actually told is one of the
        // things this experiment exists to find out — so the observation logs
        // and does nothing else.
        // 🎯 THE PROFILE IS THE SOURCE OF TRUTH FOR DIRECT MODE, and this is how
        // the extension learns it changed — the mechanism Apple's DTS answer
        // points at (forums/thread/749321), MEASURED firing on device on
        // 2026-08-17 with the right values. Deriving the routes from what we
        // OBSERVE rather than only from a message means the app and the tunnel
        // cannot end up disagreeing if a message is lost.
        protoObservation = observe(\.protocolConfiguration, options: [.new]) { [weak self] _, _ in
            guard let self = self else { return }
            let p = self.protocolConfiguration
            var enforce = false
            if #available(iOS 14.2, *) { enforce = p.enforceRoutes }
            let direct = !p.includeAllNetworks && enforce
            self.logMsg("KVO protocolConfiguration: includeAllNetworks=\(p.includeAllNetworks) "
                + "enforceRoutes=\(enforce) ⇒ \(direct ? "DIRECT" : "tunnelled")")
            // Record the intent only. Whether an apply starts, waits behind one
            // already running, or is unnecessary is the machine's decision — a
            // source that could start an apply itself could start a second.
            self.requestDirect(direct, reason: "KVO")
        }

        // ------------------------------------------------------------------
        // Deferred-setTunnelNetworkSettings bootstrap flow (Step 4 of the
        // APNs-through-tunnel refactor). We do NOT call setTunnelNetworkSettings
        // before Go has a live DTLS+TURN session.
        //
        // The reason this matters: iOS treats `setTunnelNetworkSettings(_)` as
        // "tunnel up" — that's the moment includeAllNetworks=true starts
        // capturing main-app traffic into the (still-unattached) TUN. If we
        // were to call it early to give the extension a DNS context, the
        // captcha WebView in the main app would lose all network access
        // ("offline") for the duration of bootstrap. Instead, the extension
        // resolves VK hosts via vkDirectResolver (Cloudflare 1.1.1.1:53 over
        // UDP) — see pkg/proxy/utls.go — bypassing the iOS system resolver
        // entirely. UDP to 1.1.1.1 works fine on the physical interface
        // before any routes are installed.
        //
        // Sequence:
        //   1. wgStartVKBootstrap      — launches the Go proxy in a goroutine
        //                                (VK API + TURN alloc + DTLS). No TUN.
        //   2. wgWaitBootstrapReady    — blocks up to 120s for the first conn
        //                                to report ready. Main-app polls
        //                                get_stats during .connecting status
        //                                so captchaImageURL surfaces in time
        //                                to show the WebView (the WebView
        //                                works because TUN doesn't exist yet,
        //                                so includeAllNetworks=true has
        //                                nothing to enforce — main-app
        //                                traffic flows via the physical
        //                                interface naturally).
        //   3. setTunnelNetworkSettings — applied ONCE with the full routes.
        //                                Only now does iOS honor
        //                                includeAllNetworks=true.
        //   4. wgAttachWireGuard       — opens the TUN fd and hands it to
        //                                WireGuard, which starts forwarding
        //                                packets through the already-live
        //                                TURN session.
        // ------------------------------------------------------------------
        // VKAuth: if cookie auth is enabled, read the logged-in cookie from the
        // shared Keychain and push it into the Go runtime BEFORE bootstrap. The
        // cookie is intentionally NOT in proxy_config (so it never persists in
        // the VPN providerConfiguration). With it set, GetVKCreds uses ONLY the
        // cookie path. If disabled, force it off (the process may be reused).
        let useCookieAuth = (config["use_cookie_auth"] as? Bool) ?? false
        let cookieLinks = (config["vk_cookie_links"] as? [String]) ?? []
        let cookieLinksJSON = (try? String(data: JSONSerialization.data(withJSONObject: cookieLinks), encoding: .utf8)) ?? "[]"
        if useCookieAuth, let cookie = VKCookieStore.validCookieHeader() {
            cookie.withCString { cptr in
                cookieLinksJSON.withCString { lptr in
                    wgSetVKCookieAuth(1, cptr, lptr)
                }
            }
            logMsg("VKAuth: pushed Keychain cookie + \(cookieLinks.count) call link(s) to Go runtime")
        } else {
            "".withCString { cptr in
                "[]".withCString { lptr in
                    wgSetVKCookieAuth(0, cptr, lptr)
                }
            }
            if useCookieAuth {
                logMsg("VKAuth: enabled but no valid cookie in Keychain — bootstrap will fail (re-login needed)")
            }
        }

        // ------------------------------------------------------------------
        // WBAuth: the WB (chat.wb.ru) session rides the same out-of-band path
        // as the VK cookie — read from the shared Keychain here and pushed
        // via wgSetWBAuth BEFORE bootstrap, never through proxy_config (the
        // access token must not persist in the VPN providerConfiguration).
        // The callee id (the SECOND WB account that receives the instant-call)
        // is not a secret and arrives via providerConfiguration. If disabled,
        // force it off — the extension process may be reused between modes.
        // A missing/expired session here is left to Go to report: the
        // watchdog surfaces it as a terminal auth error (re-login needed).
        let useWBAuth = (config["use_wb_auth"] as? Bool) ?? false
        let wbCallee = (config["wb_callee"] as? String) ?? ""
        if useWBAuth {
            if let sessionJSON = WBSessionStore.validSessionJSON() {
                // wgSetWBAuth returns a malloc'd C string ("" on success, the
                // failure reason otherwise) — same contract as wgProbeWBCreds,
                // so it must be freed here. Bridging hands us an OPTIONAL
                // pointer, hence the guard before String(cString:).
                var wbPushError: String = ""
                sessionJSON.withCString { sptr in
                    wbCallee.withCString { cptr in
                        if let err = wgSetWBAuth(1, sptr, cptr) {
                            wbPushError = String(cString: err)
                            free(UnsafeMutableRawPointer(mutating: err))
                        }
                    }
                }
                if wbPushError.isEmpty {
                    logMsg("WBAuth: pushed Keychain session to Go runtime (callee=\(wbCallee.isEmpty ? "<unset>" : wbCallee))")
                } else {
                    logMsg("WBAuth: wgSetWBAuth rejected the session — \(wbPushError)")
                }
            } else {
                logMsg("WBAuth: enabled but no valid session in Keychain — bootstrap will fail (re-login needed)")
            }
        } else {
            // Force WB mode off: the extension process can be reused between
            // connect attempts (VK mode after a WB attempt), and the Go-side
            // state is process-global. The returned string is ignored — an
            // enabled=0 call cannot fail — but it is still malloc'd and owned
            // by us.
            "".withCString { sptr in
                "".withCString { cptr in
                    if let ignored = wgSetWBAuth(0, sptr, cptr) {
                        free(UnsafeMutableRawPointer(mutating: ignored))
                    }
                }
            }
        }

        logMsg((isCSQTT ? "csqttStart" : "wgStartVKBootstrap") + ": launching bootstrap goroutine...")
        let (started, code) = TunnelBackend.start(csqtt: isCSQTT, proxyConfigJSON: proxyConfigJSON)
        guard let backend = started else {
            logMsg("ERROR: \(isCSQTT ? "csqttStart" : "wgStartVKBootstrap") returned \(code)")
            // The third refusal with no backend behind it — same record, so the
            // app can name this one as readily as the two guards above.
            persistStartFailure(VPNError.backendFailed(code: code))
            completionHandler(VPNError.backendFailed(code: code))
            return
        }
        self.backend = backend
        logMsg("\(isCSQTT ? "csqttStart" : "wgStartVKBootstrap") OK, handle=\(backend.handle)")

        // Wait for bootstrap in the background so completionHandler isn't
        // held for the entire (possibly captcha-solving) duration from the
        // main thread. 120s matches turnbridge's budget and comfortably
        // covers a manual captcha solve in the WebView.
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self = self else { return }

            let ready = backend.waitReady(timeoutMs: 120_000)
            switch ready {
            case 1:
                self.logMsg("waitReady: ready")
                if useCookieAuth || useWBAuth {
                    self.authErrorIsWB = useWBAuth
                    self.startAuthErrorWatchdog()
                }
            case 0:
                self.failStart(backend, at: "waitReady", line: "waitReady: timeout after 120s — aborting",
                               error: VPNError.bootstrapTimeout, completionHandler)
                return
            default:
                // csqtt names its terminal reason (a captcha it cannot show, a
                // DENIED, an unusable call link); the WireGuard path has only
                // the code. A stop during the wait answers -1 on both — the
                // common window of a Disconnect while connecting; failStart
                // reports it as the stop's.
                let reason = backend.terminalError()
                self.failStart(backend, at: "waitReady",
                               line: "waitReady: failed with code \(ready)\(reason.isEmpty ? "" : " (\(reason))") — aborting",
                               error: reason.isEmpty ? VPNError.backendFailed(code: ready) : Self.csqttStopError(reason),
                               completionHandler)
                return
            }

            // WRAP-A: fetch the WireGuard config amurcanov's server minted for
            // us via GETCONF during bootstrap, and override wg_config + the
            // tunnel address/dns/mtu (the user supplied none — the server
            // assigns them). Non-WRAP-A keeps the user-supplied values.
            var effWGConfig = wgConfig
            var effAddress = tunnelAddress
            var effDNS = dnsServers
            var effMTU = mtu
            if isWrapA {
                self.logMsg("WRAP-A: fetching GETCONF provision...")
                guard let provJSON = backend.waitWrapAProvision(timeoutMs: 30_000) else {
                    self.failStart(backend, at: "WRAP-A provision", line: "ERROR: wgWaitWrapAProvision returned null — aborting",
                                   error: VPNError.backendFailed(code: -100), completionHandler)
                    return
                }
                guard !provJSON.isEmpty,
                      let provData = provJSON.data(using: .utf8),
                      let prov = (try? JSONSerialization.jsonObject(with: provData)) as? [String: Any],
                      let uapi = prov["uapi"] as? String, !uapi.isEmpty,
                      let addr = prov["address"] as? String, !addr.isEmpty else {
                    self.failStart(backend, at: "WRAP-A provision", line: "ERROR: WRAP-A provision empty/invalid — aborting",
                                   error: VPNError.invalidConfiguration, completionHandler)
                    return
                }
                guard self.isValidTunnelAddress(addr) else {
                    self.failStart(backend, at: "WRAP-A provision", line: "ERROR: WRAP-A provision address is not a valid ip/prefix — aborting",
                                   error: VPNError.invalidConfiguration, completionHandler)
                    return
                }
                effWGConfig = uapi
                effAddress = addr
                if let d = prov["dns"] as? String, !d.isEmpty { effDNS = d }
                // The server's suggestion applies only while the user has not
                // made a choice; otherwise the Advanced setting would silently
                // do nothing on exactly the servers that provision an MTU.
                if !mtuExplicit, let m = prov["mtu"] as? Int, m > 0 {
                    effMTU = String(TunnelMTU.clamp(m))
                }
                self.logMsg("WRAP-A provisioned: address=\(effAddress) dns=\(effDNS) mtu=\(effMTU)")
            }
            // csqtt: the server's TUNCONF — address, DNS and the fixed 1300
            // MTU — the same override WRAP-A gets, guarded the same way (the
            // address comes from the network). The user's explicit MTU still
            // wins; wg_config stays a placeholder (no device on this path).
            if isCSQTT {
                guard let provJSON = backend.csqttProvisionJSON(), !provJSON.isEmpty,
                      let provData = provJSON.data(using: .utf8),
                      let prov = (try? JSONSerialization.jsonObject(with: provData)) as? [String: Any],
                      let addr = prov["address"] as? String, !addr.isEmpty,
                      self.isValidTunnelAddress(addr) else {
                    self.failStart(backend, at: "csqtt provision", line: "ERROR: csqtt provision empty/invalid — aborting",
                                   error: VPNError.invalidConfiguration, completionHandler)
                    return
                }
                effAddress = addr
                if let d = prov["dns"] as? String, !d.isEmpty { effDNS = d }
                if !mtuExplicit, let m = prov["mtu"] as? Int, m > 0 {
                    effMTU = String(TunnelMTU.clamp(m))
                }
                self.logMsg("csqtt provisioned: address=\(effAddress) dns=\(effDNS) mtu=\(effMTU)")
            }

            // Read the TURN server IP that Go picked during bootstrap and
            // persist it to the AppGroup so TunnelManager.connect() can use
            // it as NEVPNProtocol.serverAddress on the NEXT connect (Step 3).
            let turnIP = backend.relayIP()
            if turnIP.isEmpty {
                self.logMsg("WARNING: bootstrap ready but TURN IP empty — using placeholder for tunnelRemoteAddress")
            } else {
                self.logMsg("TURN server IP=\(turnIP)")
                self.persistTurnServerIP(turnIP)
            }

            // Apply the full tunnel settings ONCE. With
            // includeAllNetworks=true on the NEVPNProtocol, excludedRoutes
            // are ignored by iOS; the only traffic that stays on the
            // physical interface is what Apple always-excludes (DHCP,
            // captive networks, traffic to serverAddress, and — on
            // iOS 16.4+ with our flags — APNs/CellularServices as
            // configured on the main-app side).
            // 🚨 COME UP IN THE MODE THE PROFILE ALREADY ASKS FOR — decided
            // HERE, before the settings are built, not by a second apply after
            // the tunnel is live. iOS can restart this extension on its own
            // (jetsam, which this project has a history of) and then startTunnel
            // runs against whatever the profile says. Build 309 handled that by
            // applying the FULL routes, declaring the tunnel ready, and only
            // then re-applying DIRECT — which costs a second
            // `setTunnelNetworkSettings` (~420 ms and a fresh chance for the TUN
            // fd to move) and opens a window in which traffic the user believes
            // is going around the tunnel is going through it.
            // *(User-caught, reading the 309 startup path.)*
            let startupProto = self.protocolConfiguration
            var startupEnforce = false
            if #available(iOS 14.2, *) { startupEnforce = startupProto.enforceRoutes }
            let initialDirect = !startupProto.includeAllNetworks && startupEnforce

            let finalSettings = self.createTunnelSettings(
                address: effAddress,
                dns: effDNS,
                mtu: effMTU,
                tunnelRemoteAddress: turnIP.isEmpty ? "10.0.0.1" : turnIP,
                includeDefaultRoute: !initialDirect
            )
            if initialDirect {
                // Same reason as the live switch: a resolver reachable only
                // through the tunnel would make "outside the tunnel" mean
                // "nowhere".
                finalSettings.dnsSettings = nil
            }
            // Remember what this was built from, so DIRECT can rebuild it live.
            self.lastSettingsAddress = effAddress
            self.lastSettingsDNS = effDNS
            self.lastSettingsMTU = effMTU
            self.lastSettingsRemote = turnIP.isEmpty ? "10.0.0.1" : turnIP

            DispatchQueue.main.async {
                self.logMsg("setTunnelNetworkSettings: applying "
                    + (initialDirect ? "DIRECT routes (the profile says so)" : "full routes")
                    + " (single shot)")
                self.setTunnelNetworkSettings(finalSettings) { error in
                    if let error = error {
                        self.failStart(backend, at: "setTunnelNetworkSettings", line: "setTunnelNetworkSettings ERROR: \(error)",
                                       error: error, completionHandler)
                        return
                    }
                    self.logMsg("setTunnelNetworkSettings OK — TUN interface live")

                    // TUN fd becomes discoverable only after
                    // setTunnelNetworkSettings returns. Hand it to Go so
                    // WireGuard can attach to the already-running proxy.
                    guard let tunFd = self.findTunFileDescriptor() else {
                        self.failStart(backend, at: "TUN fd", line: "ERROR: could not find TUN fd after setTunnelNetworkSettings",
                                       error: VPNError.noTunDevice, completionHandler)
                        return
                    }
                    self.attachedTunFd = tunFd
                    self.attachedTunName = self.utunName(of: tunFd) ?? ""
                    self.logMsg("TUN fd=\(tunFd), calling \(isCSQTT ? "csqttAttach" : "wgAttachWireGuard")...")

                    let rc = backend.attach(wgConfig: effWGConfig, tunFd: tunFd)
                    if rc < 0 {
                        // A stop racing the attach reads -7 from the native
                        // bridge (the device it built is closed there) and
                        // -1 / -2 from csqtt's; failStart tells a stop from a
                        // failure by stopTunnel's own flag, not by the code.
                        self.failStart(backend, at: "attach", line: "ERROR: attach returned \(rc)",
                                       error: VPNError.backendFailed(code: rc), completionHandler)
                        return
                    }
                    self.logMsg("attach OK — tunnel fully up")
                    if isCSQTT {
                        self.startCsqttWatchdog(backend)
                    }
                    // From here the counters exist and keep changing, so the
                    // App Group copy starts with them — before the completion,
                    // so the app's very first post-connect poll already has a
                    // fallback to read if its channel is refused.
                    self.startStatsMirror(backend)
                    completionHandler(nil)

                    // Hand the machine the mode the tunnel actually came up in.
                    // Anything KVO recorded during startup is applied from here.
                    DispatchQueue.main.async {
                        self.directBecameReady(initial: initialDirect)
                    }
                }
            }
        }
    }

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        guard let msg = String(data: messageData, encoding: .utf8) else {
            completionHandler?(nil)
            return
        }

        // 🚨 THE THREE CONTROL COMMANDS ARE PARSED IN ONE PLACE. Each also
        // travels through the App-Group queue when this channel refuses it
        // ([[CommandMirror]], drained by the mirror's tick), and a second copy
        // of the parsing here would let the mirrored form accept what the
        // message form fails closed on — the pacer's strict shape above all.
        if msg.hasPrefix("solve_captcha:")
            || msg.hasPrefix("set_memstats_fast:")
            || msg.hasPrefix("set_uplink_pace:") {
            let reply = applyControlCommand(msg) ?? "bad"
            completionHandler?(reply.data(using: .utf8))
            return
        }

        if msg == "get_stats" {
            guard let backend = backend else {
                completionHandler?(nil)
                return
            }
            if let json = backend.stats() {
                completionHandler?(json.data(using: .utf8))
            } else {
                completionHandler?(nil)
            }
        } else if msg == "get_logs" {
            // Recovery path for the in-app Logs UI when SharedLogger's
            // App Group file is unavailable (improper code signing,
            // iOS-version-specific behaviour, etc): main app sends
            // "get_logs", extension reads its OWN os_log ring buffer
            // (per-process, can't be done from main app on its behalf)
            // and returns the formatted text. Main app concatenates
            // with its own OSLogReader output. Last ~30 minutes of
            // entries — enough to cover what just happened before the
            // user tapped Logs without overflowing providerMessage.
            // Independent of tunnelHandle: works even before
            // wgStartVKBootstrap completes.
            let text = OSLogReader.readOwnLogs(maxAge: 1800)
            completionHandler?(text.data(using: .utf8))
        } else if msg == "refresh_captcha_url" {
            // Main app asks the extension to hit the VK API again and
            // return a fresh captcha redirect_uri. Used by the
            // "Attempt limit reached" auto-refresh loop in the main-app
            // UI to rotate the captcha session without tearing the
            // WebView down.
            logMsg("handleAppMessage: refresh_captcha_url")
            let freshURL = backend?.refreshCaptchaURL() ?? ""
            if !freshURL.isEmpty {
                logMsg("refreshCaptchaURL: got fresh URL (\(freshURL.prefix(80))...)")
            }
            completionHandler?(freshURL.data(using: .utf8))
        } else if msg.hasPrefix("set_direct:") {
            // 🚧 DIAGNOSTIC, issue #72 — NOT a feature yet. Re-applies the
            // tunnel's ROUTES on a live session: DIRECT drops the default
            // route and the tunnel's DNS, so traffic should fall back to the
            // primary interface while the TURN pool and WireGuard stay up.
            //
            // 🚨 THE ROUTES ARE HALF THE ANSWER AND THE DOCUMENTED HALF SAYS
            // THEY ARE NOT ENOUGH: `enforceRoutes` is what makes iOS honour
            // includes/excludes, and it is IGNORED while `includeAllNetworks`
            // is true (Apple: "routing-your-vpn-network-traffic"). The app
            // flips both profile properties before sending this; what this
            // handler measures is whether the SESSION survives the pair —
            // the TUN fd above all, because Go is holding it.
            // 🚨 THE REPLY CARRIES WHAT THE ROUTES ARE, NOT WHETHER WE TRIED.
            // The app used to treat the profile it had just saved as the applied
            // state and cleared its "busy" flag the moment the message was
            // queued, so a lost or failed apply left the switch showing a mode
            // the tunnel was not in. Answering with `directSync.applied` — after
            // the machine settles — is what lets the app tell the difference.
            let on = msg.hasSuffix("1")
            requestDirect(on, reason: "message") { applied in
                completionHandler?("direct=\(applied ? 1 : 0)".data(using: .utf8))
            }
        } else if msg == "get_direct" {
            // The app's reconcile path. `sendProviderMessage` can be accepted
            // and never answered, and a blind rollback would be wrong because
            // KVO may have applied the change while the reply was lost — so the
            // app asks what actually happened instead of guessing.
            DispatchQueue.main.async {
                let s = self.directSync
                let applied = s.applied ? 1 : 0
                let want = s.desired ? 1 : 0
                let busy = s.inFlight != nil ? 1 : 0
                completionHandler?("direct=\(applied) want=\(want) busy=\(busy)".data(using: .utf8))
            }
        } else if msg.hasPrefix("debug_log:") {
            let debugMsg = String(msg.dropFirst("debug_log:".count))
            logMsg("[AppDebug] \(debugMsg)")
            completionHandler?(nil)
        } else {
            completionHandler?(nil)
        }
    }

    override func sleep(completionHandler: @escaping () -> Void) {
        // iOS calls sleep()/wake() extremely aggressively (observed: 105 times/hour,
        // some cycles as short as 0.5s). Tearing down 10 DTLS+TURN connections on
        // every sleep() and rebuilding them on wake() is catastrophic:
        //   - each rebuild triggers a fresh VK credential fetch (+ slider captcha)
        //   - sleep/wake cycles as short as 0.5s don't give us time to finish
        //   - TURN allocations have a 10-min lifetime — they survive short freezes
        //   - DTLS sessions use connection ID, so they tolerate IP changes too
        //
        // We now completely ignore sleep(). iOS may freeze the process anyway;
        // when thawed, the watchdog (in Go) detects any actually-dead tunnels
        // via lastRecvTime and forces a reconnect. Short freezes don't kill
        // anything because TURN/DTLS state persists across them.
        logMsg("sleep() — ignored (connections persist through iOS freeze)")
        completionHandler()
    }

    override func wake() {
        logMsg("wake() — running fast-path health check")

        // Ask Go to do a quick tunnel-health check with tighter thresholds
        // than the normal 30-second watchdog: if even a couple of pion
        // permission/binding errors accumulated while we were asleep, we'd
        // rather force an immediate reconnect now (~5 seconds) than let
        // the user tap Safari and hit a broken tunnel.
        //
        // In full-tunnel mode (includeAllNetworks=true) there is no
        // excludedRoutes list to refresh on network path changes — Apple
        // ignores excludedRoutes with this flag set, so a cell/Wi-Fi
        // handoff doesn't require re-applying tunnel settings. The Go
        // watchdog handles post-wake reconnect if any TURN session
        // actually died during freeze.
        backend?.wakeHealthCheck()
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        let started = Date()
        let elapsedMs: () -> Int = { Int(Date().timeIntervalSince(started) * 1000) }
        logMsg("stopTunnel: entered (reason=\(reason.rawValue))")
        // First, before any clear and before turnOff: a start still in flight
        // reads it to complete as "stopped", a watchdog install that arrives
        // after this point is refused.
        backendLock.lock()
        _stopRequested = true
        backendLock.unlock()
        stopPathMonitoring()
        stopAuthErrorWatchdog()
        stopCsqttWatchdog()
        stopStatsMirror()
        // The routing verdict dies with the session that produced it: the next
        // switch must be answered by ITS OWN apply, and a file left here would
        // otherwise confirm a change nobody made.
        DirectMirror.clear(from: AppGroup.containerURL)

        // Safety net: ensure completionHandler is called exactly once
        // within 3 seconds even if wgTurnOff hangs. Without this, iOS
        // waits its full 20s NESMVPNSessionStateStopping timeout + 5s
        // Disposing timeout = 26s before user sees Disconnected. The
        // race is harmless: if wgTurnOff completes first, callOnce
        // marks called=true and the timer fires harmlessly later.
        let lock = NSLock()
        var called = false
        let callOnce: (String) -> Void = { [weak self] origin in
            lock.lock()
            let firstCall = !called
            called = true
            lock.unlock()
            if firstCall {
                self?.logMsg("stopTunnel: calling completionHandler from \(origin) (\(elapsedMs())ms)")
                completionHandler()
            }
        }
        DispatchQueue.global(qos: .userInitiated).asyncAfter(deadline: .now() + 3.0) {
            callOnce("safety-net 3s timeout")
        }

        if let backend = backend {
            logMsg("stopTunnel: calling turnOff(\(backend.isCSQTT ? "csqtt" : "wg") \(backend.handle))")
            backend.turnOff()
            self.clearBackend(backend)
            logMsg("stopTunnel: turnOff returned (\(elapsedMs())ms total)")
        } else {
            logMsg("stopTunnel: no active tunnel, skipping turnOff")
        }
        callOnce("normal path")
    }

    // MARK: - NWPathMonitor (passive network state logging)

    private func startPathMonitoring() {
        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [weak self] path in
            guard let self = self else { return }

            // Process the path event after the (possibly async) SSID
            // refresh completes — describePath reads currentWiFiSSID.
            let process = { [weak self] in
                guard let self = self else { return }
                let desc = self.describePath(path)
                // Deduplicate identical updates — NWPathMonitor sometimes
                // fires multiple times on a single transition (DNS update,
                // IPv6 configuration, etc.) without meaningful change.
                if desc != self.lastPathDescription {
                    self.logMsg("[PathMonitor] \(desc)")
                    self.lastPathDescription = desc
                    // Trigger an out-of-band Go-side pathstats snapshot so
                    // transient interfaces visited between the 60s pathstats
                    // ticks (e.g. ~20s on cellular during a wifi-cellular-wifi
                    // handover, see vpn.wifi-lte-wifi.1.log 2026-05-08) appear
                    // in the log stream. Cheap (one log line) and called on
                    // any desc-change (including flag-only flips, which are
                    // diagnostically interesting even though we skip the
                    // bridge call below).
                    let essential = self.pathEssentialIdentity(path)
                    let backendNow = self.backend
                    if backendNow == nil {
                        // The tunnel's own start report (and anything iOS
                        // fires before the backend exists): nothing to
                        // forward, but the gate below must judge the FIRST
                        // event after the backend appears against THIS
                        // network, not against nothing. Without the seed a
                        // flag-only flip after a wake (dns dropped, same
                        // wifi, same ssid — vpn 2026-09-11 17:29:00, 8.5 min
                        // after the start) counted as a network change:
                        // 50 csqtt workers restarted, 5 slots marked for
                        // 10m30s; on native the same ghost runs the
                        // variant-A restart of every session.
                        self.lastPathEssentialIdentity = essential
                        self.logMsg("[PathMonitor] no backend yet — path identity seeded (\(essential))")
                    }
                    if let backend = backendNow {
                        backend.logPathSnapshot(desc)

                        // Essential-identity gate: skip the bridge call
                        // when only flag attributes (dns/expensive/
                        // constrained/v4/v6) flipped on the same iface +
                        // ssid + status. Such "events" are iOS internal
                        // state updates, not real network changes — see
                        // lastPathEssentialIdentity comment for the
                        // 2026-05-15 16:36 motivating case. The identity
                        // is seeded above while the backend is nil.
                        if essential == self.lastPathEssentialIdentity {
                            self.logMsg("[PathMonitor] flag-only change (\(essential)) — bridge call skipped")
                            return
                        }
                        self.lastPathEssentialIdentity = essential

                        // Branch on iface type. `iface=other` satisfied
                        // events almost always mean our own TUN device
                        // (utun*) became os-default during a brief
                        // recursive-routing fallback window between
                        // physical interface changes — Apple DTS has
                        // confirmed VPN tunnels show up as
                        // InterfaceType.other (forum thread 706963).
                        // Observed pattern (vpn.over24h.log 2026-05-13
                        // 15:26 outage):
                        //   T+0      unsatisfied <real-iface>     ← wgPathChanged (mark in-use)
                        //   T+162ms  satisfied iface=other        ← MUST extend pause, NOT re-mark
                        //   T+3.3s   satisfied <new-real-iface>   ← wgPathChanged (mark + extend)
                        //
                        // Without the wgPathInTransition path, the
                        // 500ms pause from the unsatisfied event expires
                        // before the new real interface arrives, so
                        // conns acquire fresh slots during the gap,
                        // their allocations end up dead/486-blocked,
                        // and the pool cascade-saturates.
                        let isOther = path.status == .satisfied
                            && !path.usesInterfaceType(Network.NWInterface.InterfaceType.wifi)
                            && !path.usesInterfaceType(Network.NWInterface.InterfaceType.cellular)
                            && !path.usesInterfaceType(Network.NWInterface.InterfaceType.wiredEthernet)
                            && !path.usesInterfaceType(Network.NWInterface.InterfaceType.loopback)
                            && path.usesInterfaceType(Network.NWInterface.InterfaceType.other)
                        if isOther {
                            // Extend pause-acquire only, no smart-pause
                            // re-marking. See wgPathInTransition in
                            // bridge.go.
                            backend.pathInTransition()
                        } else {
                            // Pre-emptive saturation marking — tell Go
                            // side that a path change just happened so
                            // it marks in-use slots as quota-locked
                            // BEFORE the inevitable 486 burst. See
                            // wgPathChanged in bridge.go.
                            backend.pathChanged()
                            // A satisfied real interface is a path the sessions
                            // can be rebuilt on; an unsatisfied one is not.
                            if path.status == .satisfied {
                                backend.pathUp()
                            }
                        }
                    }
                }
            }

            // SSID enrichment for wifi paths. NEHotspotNetwork.fetchCurrent
            // is async and may return nil if iOS denies our context (e.g.
            // missing entitlement) — we still proceed in either case so
            // path event logging never blocks on the SSID lookup.
            if path.usesInterfaceType(Network.NWInterface.InterfaceType.wifi) {
                NEHotspotNetwork.fetchCurrent { [weak self] network in
                    guard let self = self else { return }
                    // 🚨 BACK ONTO THE PATH QUEUE FIRST. fetchCurrent answers on
                    // a queue of its own, so without this hop the SSID, the
                    // dedup key and the identity gate were written from that
                    // queue on wifi and from pathMonitorQueue on everything
                    // else (§65 of 2026-09-07). Every store below, and every
                    // read in describePath / pathEssentialIdentity, is on
                    // pathMonitorQueue now; stopPathMonitoring clears there too.
                    self.pathMonitorQueue.async {
                        // Sanitize the network-controlled SSID before it
                        // reaches any log sink (describePath → vpn.log, and
                        // describePath → wgLogPathSnapshot → Go pathstats): an
                        // AP named with embedded CR/LF could otherwise forge
                        // log lines.
                        if let rawSSID = network?.ssid {
                            self.currentWiFiSSID = SharedLogger.sanitizeField(rawSSID, maxLength: 64)
                        } else {
                            self.currentWiFiSSID = nil
                        }
                        process()
                    }
                }
            } else {
                self.currentWiFiSSID = nil
                process()
            }
        }
        monitor.start(queue: pathMonitorQueue)
        // Started, THEN installed: a stop that landed in between refuses the
        // install and cancels this monitor (swapPathMonitor); the handler does
        // not read the slot, so an event in the gap is processed as usual.
        swapPathMonitor(monitor)
        logMsg("[PathMonitor] started")
    }

    private func stopPathMonitoring() {
        // Idempotent and thread-safe: stopTunnel and failStart may both get
        // here, from different threads — the slot is swapped under the lock.
        swapPathMonitor(nil)
        // The path state is owned by pathMonitorQueue (see the fetchCurrent
        // hop above): clearing it from stopTunnel's thread was the other half
        // of the §65 race. Queued after the cancel, so it runs after every
        // event the monitor had already delivered. An SSID fetch still in
        // flight at the stop lands after this clear and runs its event on
        // whatever backend is installed by then — nil, this instance having
        // been stopped (a provider instance serves one session) — and re-seeds
        // the identity with the network it is on: harmless either way.
        pathMonitorQueue.async { [weak self] in
            guard let self = self else { return }
            self.lastPathDescription = nil
            self.lastPathEssentialIdentity = nil
            self.currentWiFiSSID = nil
        }
    }

    // pathEssentialIdentity returns a key that captures only the network-
    // identity attributes of a path: status (satisfied/unsatisfied/
    // requiresConnection), interface type (wifi/cellular/wired/loopback/
    // other), SSID for wifi, and unsatisfiedReason for unsatisfied. It
    // EXCLUDES flag attributes (dns/expensive/constrained/v4/v6) that iOS
    // toggles on a fixed network without a real change. Used by the
    // PathMonitor handler to gate the wgPathChanged bridge call so that
    // iOS-internal flag flips don't trigger full smart-pause marking.
    //
    // Safe to call only from pathMonitorQueue: reads currentWiFiSSID, which
    // is written there alone — the SSID-fetch callback hops back onto the
    // queue before it stores (see startPathMonitoring).
    private func pathEssentialIdentity(_ path: Network.NWPath) -> String {
        let status: String
        switch path.status {
        case .satisfied: status = "satisfied"
        case .unsatisfied: status = "unsatisfied"
        case .requiresConnection: status = "requiresConnection"
        @unknown default: status = "unknown"
        }
        var iface = "none"
        if path.usesInterfaceType(Network.NWInterface.InterfaceType.wifi) { iface = "wifi" }
        else if path.usesInterfaceType(Network.NWInterface.InterfaceType.cellular) { iface = "cellular" }
        else if path.usesInterfaceType(Network.NWInterface.InterfaceType.wiredEthernet) { iface = "wired" }
        else if path.usesInterfaceType(Network.NWInterface.InterfaceType.loopback) { iface = "loopback" }
        else if path.usesInterfaceType(Network.NWInterface.InterfaceType.other) { iface = "other" }
        var components = [status, "iface=\(iface)"]
        if iface == "wifi", let ssid = currentWiFiSSID {
            components.append("ssid=\"\(ssid)\"")
        }
        if path.status == .unsatisfied {
            let reason: String
            switch path.unsatisfiedReason {
            case .notAvailable: reason = "n/a"
            case .cellularDenied: reason = "cellular-denied"
            case .wifiDenied: reason = "wifi-denied"
            case .localNetworkDenied: reason = "local-net-denied"
            case .vpnInactive: reason = "vpn-inactive"
            @unknown default: reason = "unknown"
            }
            components.append("reason:\(reason)")
        }
        return components.joined(separator: " ")
    }

    private func describePath(_ path: Network.NWPath) -> String {
        let status: String
        switch path.status {
        case .satisfied: status = "satisfied"
        case .unsatisfied: status = "unsatisfied"
        case .requiresConnection: status = "requiresConnection"
        @unknown default: status = "unknown"
        }
        var iface = "none"
        if path.usesInterfaceType(Network.NWInterface.InterfaceType.wifi) { iface = "wifi" }
        else if path.usesInterfaceType(Network.NWInterface.InterfaceType.cellular) { iface = "cellular" }
        else if path.usesInterfaceType(Network.NWInterface.InterfaceType.wiredEthernet) { iface = "wired" }
        else if path.usesInterfaceType(Network.NWInterface.InterfaceType.loopback) { iface = "loopback" }
        else if path.usesInterfaceType(Network.NWInterface.InterfaceType.other) { iface = "other" }
        var attrs: [String] = []
        if path.isExpensive { attrs.append("expensive") }
        if path.isConstrained { attrs.append("constrained") }
        if path.supportsIPv4 { attrs.append("v4") }
        if path.supportsIPv6 { attrs.append("v6") }
        if path.supportsDNS { attrs.append("dns") }
        // SSID of the current WiFi network if we're on wifi and
        // fetchCurrent succeeded. Useful for "what was that mystery
        // [expensive,constrained] WiFi" diagnosis. Quoted because SSIDs
        // can contain spaces / special chars.
        if iface == "wifi", let ssid = currentWiFiSSID {
            attrs.append("ssid=\"\(ssid)\"")
        }
        // For unsatisfied paths, include Apple's machine-readable reason
        // so post-mortem can distinguish "user denied cellular" from
        // "no available network" etc. iOS 14.2+ API; deploymentTarget 15.0
        // guarantees availability.
        if path.status == .unsatisfied {
            let reason: String
            switch path.unsatisfiedReason {
            case .notAvailable: reason = "n/a"
            case .cellularDenied: reason = "cellular-denied"
            case .wifiDenied: reason = "wifi-denied"
            case .localNetworkDenied: reason = "local-net-denied"
            case .vpnInactive: reason = "vpn-inactive"
            @unknown default: reason = "unknown"
            }
            attrs.append("reason:\(reason)")
        }
        let attrStr = attrs.isEmpty ? "" : " [\(attrs.joined(separator: ","))]"
        return "\(status) iface=\(iface)\(attrStr)"
    }

    // MARK: - Network Settings

    /// True iff `address` is a well-formed `ip` or `ip/prefix` whose host part
    /// is a valid IPv4/IPv6 literal. Guards the WRAP-A GETCONF provision path
    /// against a malicious/compromised server returning "/" or "//" (non-empty,
    /// so it passes the isEmpty check) which would otherwise crash the
    /// extension in createTunnelSettings.
    private func isValidTunnelAddress(_ address: String) -> Bool {
        let parts = address.split(separator: "/", omittingEmptySubsequences: false)
        guard let host = parts.first, !host.isEmpty else { return false }
        let h = String(host)
        return IPv4Address(h) != nil || IPv6Address(h) != nil
    }

    private func createTunnelSettings(
        address: String,
        dns: String,
        mtu: String,
        tunnelRemoteAddress: String,
        includeDefaultRoute: Bool = true
    ) -> NEPacketTunnelNetworkSettings {
        // Defensive: `address` can originate from an untrusted source (the
        // WRAP-A GETCONF provision, or an imported backup's tunnelAddress). A
        // value like "/" splits to an empty array, so index [0] would trap and
        // crash the extension. Fall back to the raw string instead of crashing
        // (the WRAP-A provision path also rejects malformed addresses up front
        // via isValidTunnelAddress).
        let parts = address.split(separator: "/")
        let ip = parts.first.map(String.init) ?? address
        let prefix = parts.count > 1 ? Int(parts[1]) ?? 24 : 24

        // tunnelRemoteAddress is a cosmetic label per NEPacketTunnelNetworkSettings
        // docs — the actual always-excluded address for iOS full-tunnel mode is
        // NEVPNProtocol.serverAddress (set in the main app, see Step 3 / the
        // AppGroup-cached TURN IP). We still pass the TURN IP here for
        // consistency and so Settings > VPN shows a sensible value.
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: tunnelRemoteAddress)

        let ipv4 = NEIPv4Settings(addresses: [ip], subnetMasks: [prefixToSubnet(prefix)])
        // includeDefaultRoute=false is for the Phase 1 "DNS-only" call: we
        // need iOS to give the extension a DNS resolver context so Go-side
        // dial(login.vk.ru) works during bootstrap, but we don't want to
        // capture system traffic into the tunnel before TUN is actually
        // attached.
        //
        // 🚨 THIS COMMENT USED TO CLAIM MORE THAN WE KNOW, AND IT MISLED A
        // DESIGN (2026-08-17). It said an empty `includedRoutes` "keeps the
        // tunnel routing-inert" under `includeAllNetworks=true`. **That was
        // never measured.** What Phase 1 shows is that OUR OWN bootstrap dial
        // works during those few seconds; nobody has ever checked whether
        // other apps' traffic is captured then — and Apple's documentation
        // says the opposite of the convenient reading: with
        // `includeAllNetworks=true` the system routes ALL traffic through the
        // tunnel, `excludedRoutes` have no effect, and `enforceRoutes` — the
        // property that makes includes/excludes binding — is ignored
        // ("routing-your-vpn-network-traffic").
        // ⇒ Treat this parameter as "do not ASK for the default route yet",
        // never as "traffic will stay outside". A DIRECT mode cannot be built
        // on it while IAN is true. *(User-caught: I proposed exactly that.)*
        ipv4.includedRoutes = includeDefaultRoute ? [NEIPv4Route.default()] : []
        // No excludedRoutes: with includeAllNetworks=true on the VPN profile,
        // iOS ignores excludedRoutes entirely (Apple docs). The only
        // always-excluded destination is the serverAddress (see above), plus
        // Apple's built-in list (DHCP, captive networks, cellular services
        // when flagged). Removing excludedRoutes here keeps the intent
        // explicit.
        ipv4.excludedRoutes = []
        settings.ipv4Settings = ipv4

        if !dns.isEmpty {
            let dnsAddresses = dns.split(separator: ",").map { String($0).trimmingCharacters(in: .whitespaces) }
            settings.dnsSettings = NEDNSSettings(servers: dnsAddresses)
        }

        if let mtuInt = Int(mtu) {
            settings.mtu = NSNumber(value: mtuInt)
        }

        return settings
    }

    private func prefixToSubnet(_ prefix: Int) -> String {
        var mask: UInt32 = 0
        for i in 0..<prefix {
            mask |= (1 << (31 - i))
        }
        return "\(mask >> 24).\((mask >> 16) & 0xFF).\((mask >> 8) & 0xFF).\(mask & 0xFF)"
    }

    // MARK: - DIRECT mode (DIAGNOSTIC, issue #72)

    /// Re-applies the tunnel settings on a RUNNING session: DIRECT strips the
    /// default route and the tunnel DNS, and back again restores both. The 30
    /// VK connections and the TUN descriptor are untouched, which is the whole
    /// point — a reconnect cannot give that.
    ///
    /// 🚨 EVERY MUTATION BELOW HAPPENS ON THE MAIN QUEUE, and that is load
    /// bearing rather than tidy. DIRECT has TWO sources — KVO on
    /// `protocolConfiguration` and the `set_direct:` provider message — which
    /// normally carry the SAME desired state by two paths, and they arrive on
    /// whatever thread iOS chooses. Serialising them is what makes "one apply at
    /// a time" true; [[DirectRouteSync]] is what makes the last intent win.
    private var directSync = DirectRouteSync(applied: false)

    /// False until the first `setTunnelNetworkSettings` has succeeded and the
    /// machine has been told which mode the tunnel came up in. Before that there
    /// is nothing to re-apply and `lastSettings*` is empty.
    private var directReady = false

    /// A desired state that arrived during startup. Recorded rather than
    /// dropped: KVO is registered before the settings exist, so a flip in that
    /// window is real and would otherwise vanish.
    private var directPendingBeforeReady: Bool?

    /// Reply handlers waiting for the machine to come to rest. They are answered
    /// with what the routes ACTUALLY are, never with what was asked for.
    private var directWaiters: [(Bool) -> Void] = []

    /// Records a desired DIRECT state from any source and drives the applier.
    /// `completion` is called once the machine settles, with the APPLIED value.
    private func requestDirect(_ direct: Bool, reason: String,
                               completion: ((Bool) -> Void)? = nil) {
        DispatchQueue.main.async { [weak self] in
            guard let self = self else { completion?(false); return }
            if let completion = completion { self.directWaiters.append(completion) }

            guard self.directReady else {
                self.directPendingBeforeReady = direct
                self.logMsg("direct: \(direct ? "ON" : "OFF") via \(reason) arrived before the tunnel "
                    + "had settings — recorded, honoured once it is up")
                return
            }
            self.logMsg("direct: \(direct ? "ON" : "OFF") requested via \(reason) "
                + "(routes are \(self.directSync.applied ? "DIRECT" : "tunnelled"))")

            if let next = self.directSync.intend(direct) {
                self.performDirectApply(next, reason: reason)
            } else if self.directSync.inFlight != nil {
                // 🎯 NOT a dropped request: it is in `desired`, and the running
                // apply's completion will pick it up. This is the case the old
                // `routesAreDirect` flag got wrong by deciding it was a no-op.
                self.logMsg("direct: an apply is already in flight — it will pick this up")
            } else {
                self.settleDirect()
            }
        }
    }

    /// Applies one state. Main queue only, and only ever called by the machine.
    private func performDirectApply(_ direct: Bool, reason: String) {
        guard !lastSettingsAddress.isEmpty else {
            logMsg("direct: 🚨 no settings recorded — the tunnel never finished starting; intent dropped")
            _ = directSync.finish(ok: false)
            settleDirect()
            return
        }
        let fdBefore = findTunFileDescriptor() ?? -1
        logMsg("direct: applying \(direct ? "ON" : "OFF") (\(reason)); "
            + "fd before=\(fdBefore) attached=\(attachedTunFd)")

        let settings = createTunnelSettings(
            address: lastSettingsAddress,
            dns: lastSettingsDNS,
            mtu: lastSettingsMTU,
            tunnelRemoteAddress: lastSettingsRemote,
            includeDefaultRoute: !direct
        )
        if direct {
            // A resolver that is only reachable THROUGH the tunnel would make
            // "outside the tunnel" mean "nowhere". Hand DNS back to the system.
            settings.dnsSettings = nil
        }

        let t0 = Date()
        setTunnelNetworkSettings(settings) { [weak self] error in
            guard let self = self else { return }
            DispatchQueue.main.async {
                let ms = Int(Date().timeIntervalSince(t0) * 1000)
                if let error = error {
                    self.logMsg("direct: 🚨 setTunnelNetworkSettings FAILED after \(ms) ms: \(error)")
                    self.afterDirectApply(ok: false)
                    return
                }
                // 🚨 A MOVED DESCRIPTOR IS A FAILURE, NOT A FOOTNOTE. Go was
                // handed the fd once, at attach. If iOS built a new utun,
                // wireguard-go is writing into a dead one and the datapath is
                // gone while every status still reads healthy — so this must
                // never be reported as a successful switch. Measured 5 → 5
                // across seven applies on device, so this is the branch that
                // should never run; if it ever does, a reconnect is the only
                // thing that can rebuild the descriptor.
                // Decided by the utun's NAME, seen through every descriptor
                // that names one: the attached descriptor must still name the
                // interface it was attached to, and no OTHER interface may have
                // appeared. A duplicate of the attached descriptor (the bridge
                // dup(2)s it) names the same utun and is not a move.
                let names = self.utunDescriptors()
                let attachedNow = names[self.attachedTunFd] ?? "<gone>"
                let strangers = names.values.filter { $0 != self.attachedTunName }
                if attachedNow != self.attachedTunName || !strangers.isEmpty {
                    self.logMsg("direct: 🚨🚨 THE TUN MOVED (attached fd \(self.attachedTunFd) was "
                        + "\(self.attachedTunName), now \(attachedNow); utun fds \(names)) after \(ms) ms "
                        + "— Go holds a dead descriptor. Reporting failure and reconnecting rather "
                        + "than claiming success.")
                    self.afterDirectApply(ok: false)
                    self.cancelTunnelWithError(VPNError.tunDescriptorMoved)
                    return
                }
                self.logMsg("direct: \(direct ? "ON" : "OFF") applied in \(ms) ms; "
                    + "fd \(self.attachedTunFd) still \(self.attachedTunName) (utun fds \(names)) ✅ "
                    + "Go's descriptor is still valid")
                self.afterDirectApply(ok: true)
            }
        }
    }

    /// The completion half of the machine: either start what is still owed, or
    /// come to rest and answer everyone waiting. Main queue only.
    private func afterDirectApply(ok: Bool) {
        if let next = directSync.finish(ok: ok) {
            logMsg("direct: still owed \(next ? "ON" : "OFF") — applying it now"
                + (ok ? " (the profile moved while the last apply was in flight)" : " (retry)"))
            performDirectApply(next, reason: ok ? "queued" : "retry")
        } else {
            settleDirect()
        }
    }

    /// Answers every pending reply with the state the routes are ACTUALLY in.
    private func settleDirect() {
        if directSync.isStuck {
            logMsg("direct: 🚨 GIVING UP after \(DirectRouteSync.maxAttempts) attempts — the profile "
                + "says \(directSync.desired ? "DIRECT" : "tunnelled") but the routes are "
                + "\(directSync.applied ? "DIRECT" : "tunnelled"). The app is told the ROUTES.")
        }
        let applied = directSync.applied
        // 🚨 THE SAME ANSWER GOES INTO THE APP GROUP, and this is the single
        // point that may write it: the machine has come to rest, so `applied`
        // is a finished apply rather than an intent. On a build re-signed by a
        // third party the provider channel is refused outright, the app's
        // `set_direct:` never hears back, and an unconfirmed OFF used to be
        // repaired by RECONNECTING the whole tunnel — the user's report of
        // 2026-10-25. The file is the channel such a build still has.
        DirectMirror.write(direct: applied, into: AppGroup.containerURL)
        let waiters = directWaiters
        directWaiters.removeAll()
        for waiter in waiters { waiter(applied) }
    }

    /// Called once, from the successful first `setTunnelNetworkSettings`, with
    /// the mode the tunnel actually came up in.
    private func directBecameReady(initial: Bool) {
        directSync = DirectRouteSync(applied: initial)
        directReady = true
        logMsg("direct: the tunnel came up \(initial ? "DIRECT" : "tunnelled") "
            + "in its FIRST settings — no second apply needed")
        if let pending = directPendingBeforeReady {
            directPendingBeforeReady = nil
            requestDirect(pending, reason: "deferred-from-startup")
        } else {
            settleDirect()
        }
    }

    // MARK: - TUN File Descriptor Discovery

    private func findTunFileDescriptor() -> Int32? {
        for fd: Int32 in 0...1024 {
            if utunName(of: fd) != nil {
                return fd
            }
        }
        return nil
    }

    /// The utun interface name a descriptor is bound to, or nil if it is not
    /// a utun control socket.
    private func utunName(of fd: Int32) -> String? {
        var buf = [CChar](repeating: 0, count: Int(IFNAMSIZ))
        var len = socklen_t(buf.count)
        guard getsockopt(fd, 2 /* SYSPROTO_CONTROL */, 2 /* UTUN_OPT_IFNAME */, &buf, &len) == 0 else {
            return nil
        }
        let name = String(cString: buf)
        return name.hasPrefix("utun") ? name : nil
    }

    /// Every descriptor in this process that names a utun, with its name —
    /// the attached one, its duplicate in Go, and any stranger.
    private func utunDescriptors() -> [Int32: String] {
        var out: [Int32: String] = [:]
        for fd: Int32 in 0...1024 {
            if let name = utunName(of: fd) { out[fd] = name }
        }
        return out
    }
}

// MARK: - Errors

/// 🚨 `CustomNSError` IS NOT DECORATION — WITHOUT IT THE APP CANNOT SAY WHY THE
/// TUNNEL DIED. A plain Swift enum bridges to NSError as code 0 with an empty
/// userInfo, and it is that bridged NSError — not this enum — that crosses to
/// the app, because `errorDescription` is computed on access and does not
/// survive the process boundary. Every one of the six branches below therefore
/// reached the user as the same bare "(PacketTunnel VPNError error 0)", which
/// is what the user's report of 2026-10-24 shows: the reason was not merely
/// cryptic, it was ABSENT, and six unrelated causes were indistinguishable both
/// on screen and in the log line `Туннель остановился: … [PacketTunnel 0]`.
///
/// With the conformance each case carries its own code AND its text in
/// `NSLocalizedDescriptionKey`, the two things the app's `failureText` reads —
/// the same shape `stoppedDuringStartError` and `csqttStopError` already use,
/// and for the same reason.
enum VPNError: Error, LocalizedError, CustomNSError {
    case noConfiguration
    case invalidConfiguration
    case noTunDevice
    case backendFailed(code: Int32)
    case bootstrapTimeout
    /// A re-apply of the tunnel settings left a DIFFERENT utun behind, so the
    /// descriptor wireguard-go was handed at attach is dead. Not observed on
    /// device (fd 5 → 5 across seven applies), and fatal if it ever is: the
    /// datapath is gone while every status still reads healthy.
    case tunDescriptorMoved

    /// Kept as the domain iOS has been logging all along, so an old report
    /// still greps: the pair in the log line is "PacketTunnel.VPNError N", and
    /// only the code changes meaning.
    static var errorDomain: String { "PacketTunnel.VPNError" }

    /// 🚨 DISTINCT PER CASE, and never renumbered casually: this code is the
    /// one thing that survives the boundary regardless of how iOS treats
    /// userInfo, so it is what a report is diagnosed by.
    var errorCode: Int {
        switch self {
        case .noConfiguration: return 1
        case .invalidConfiguration: return 2
        case .noTunDevice: return 3
        case .backendFailed: return 4
        case .bootstrapTimeout: return 5
        case .tunDescriptorMoved: return 6
        }
    }

    var errorUserInfo: [String: Any] {
        [NSLocalizedDescriptionKey: errorDescription ?? "VPN error \(errorCode)"]
    }

    var errorDescription: String? {
        switch self {
        case .noConfiguration:
            return "Расширение не получило конфигурацию туннеля (профиль без настроек — переподключитесь)"
        case .invalidConfiguration:
            return "В конфигурации не хватает обязательных полей (wg_config / proxy_config)"
        case .noTunDevice:
            return "Не удалось открыть TUN-интерфейс"
        case .backendFailed(let code):
            return "Бэкенд туннеля завершился с кодом \(code)"
        case .bootstrapTimeout:
            return "VK-бутстрап не завершился за 120 с (возможно, требуется капча)"
        case .tunDescriptorMoved:
            return "Смена маршрутизации заменила TUN-интерфейс — переподключение"
        }
    }
}

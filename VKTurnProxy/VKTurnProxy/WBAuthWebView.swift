import SwiftUI
import WebKit

/// Outcome of a WBAuthWebView login session.
enum WBAuthResult {
    /// The logged-in session was captured: the three chat.wb.ru cookies
    /// (`wbid-sdk-access-token` JWT, httpOnly `wbid-sdk-validation-key`,
    /// `device_id`) + the JWT's `exp` (~30 days).
    case harvested(accessToken: String, validationKey: String, deviceID: String, expiry: Date)
    /// The user closed the sheet without completing login.
    case cancelled
}

/// WBAuthWebView — embedded WB (Wildberries) login for the WB cred path
/// (see pkg/proxy/creds_wb.go + WBSessionStore). The WB shape of
/// VKAuthWebView: the user signs in with a phone number + SMS code manually
/// on chat.wb.ru; we watch the webview's own cookie store for the three
/// session cookies and hand them back via `onResult` — but ONLY once the WB
/// ID flow has redirected back to chat.wb.ru. The "only once" matters: WB ID
/// issues the cookies right after the SMS code is accepted, and for a fresh
/// number the flow then STILL shows the "enter your name" profile step —
/// harvesting on cookie presence alone closed the sheet mid-registration
/// (user-caught 2026-10-22). `wbid-sdk-validation-key` is HttpOnly, so it is
/// only visible through WKHTTPCookieStore.getAllCookies() (NOT
/// document.cookie) — harvesting happens here in Swift, not via injected JS.
struct WBAuthWebView: View {
    let onResult: (WBAuthResult) -> Void

    @State private var harvested = false
    @State private var statusText = "Войдите в WB по номеру телефона (код придёт в СМС). Если WB попросит имя — заполните его: окно закроется само."

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Text("Вход в WB").font(.headline)
                Spacer()
                Button("Отмена") { onResult(.cancelled) }
                    .font(.headline)
            }
            .padding()

            WBAuthWKWebView(
                onHarvested: { token, vkey, device, expiry in
                    guard !harvested else { return }
                    harvested = true
                    onResult(.harvested(accessToken: token,
                                        validationKey: vkey,
                                        deviceID: device,
                                        expiry: expiry))
                },
                onStatus: { statusText = $0 }
            )

            Text(statusText)
                .font(.caption)
                .foregroundColor(.secondary)
                .multilineTextAlignment(.center)
                .padding(8)
        }
    }
}

/// UIViewRepresentable wrapping a WKWebView that loads chat.wb.ru and polls
/// its cookie store for the three WB session cookies.
struct WBAuthWKWebView: UIViewRepresentable {
    let onHarvested: (_ accessToken: String, _ validationKey: String,
                      _ deviceID: String, _ expiry: Date) -> Void
    let onStatus: (String) -> Void

    func makeCoordinator() -> Coordinator {
        Coordinator(onHarvested: onHarvested, onStatus: onStatus)
    }

    func makeUIView(context: Context) -> WKWebView {
        let config = WKWebViewConfiguration()
        // Non-persistent store → a clean login each time (no stale cookies from
        // a previous account). We read the harvested cookies from THIS store.
        config.websiteDataStore = WKWebsiteDataStore.nonPersistent()
        let webView = WKWebView(frame: .zero, configuration: config)
        webView.navigationDelegate = context.coordinator
        context.coordinator.webView = webView
        // chat.wb.ru redirects an unauthenticated session to the WB ID flow
        // (login with phone + SMS code), which sets the three session cookies
        // on .wb.ru — all three are caught below on any *.wb.ru domain.
        if let url = URL(string: "https://chat.wb.ru/") {
            webView.load(URLRequest(url: url))
        }
        context.coordinator.startPolling()
        return webView
    }

    func updateUIView(_ webView: WKWebView, context: Context) {}

    static func dismantleUIView(_ webView: WKWebView, coordinator: Coordinator) {
        coordinator.stopPolling()
    }

    class Coordinator: NSObject, WKNavigationDelegate {
        let onHarvested: (_ accessToken: String, _ validationKey: String,
                          _ deviceID: String, _ expiry: Date) -> Void
        let onStatus: (String) -> Void
        weak var webView: WKWebView?
        private var timer: Timer?
        private var done = false

        init(onHarvested: @escaping (_ accessToken: String, _ validationKey: String,
                                     _ deviceID: String, _ expiry: Date) -> Void,
             onStatus: @escaping (String) -> Void) {
            self.onHarvested = onHarvested
            self.onStatus = onStatus
        }

        func startPolling() {
            // The trio is issued as soon as WB ID accepts the SMS code —
            // possibly BEFORE the flow is really over (the profile step for a
            // fresh number) — so tryHarvest pairs cookie completeness with the
            // back-on-chat.wb.ru gate and polls until BOTH hold.
            timer = Timer.scheduledTimer(withTimeInterval: 1.2, repeats: true) { [weak self] _ in
                self?.tryHarvest()
            }
        }

        func stopPolling() {
            timer?.invalidate()
            timer = nil
        }

        func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
            tryHarvest()
        }

        // MARK: - Login-complete gate

        /// The host the login flow must land back on. The webview OPENS on
        /// chat.wb.ru, which bounces an unauthenticated session into the WB ID
        /// flow — and WB ID sends the user BACK to chat.wb.ru once the whole
        /// flow (phone + SMS code +, for a fresh number, the "enter your name"
        /// profile step) is complete. Only that return is a harvest signal:
        /// earlier, cookie presence says "a session exists", not "the login is
        /// finished" — the cookies are issued right after the SMS code, while
        /// the profile step is still on screen (user-caught 2026-10-22).
        private static let destinationHost = "chat.wb.ru"

        private static func isBackOnDestination(_ url: URL?) -> Bool {
            guard let host = url?.host?.lowercased() else { return false }
            return host == destinationHost || host.hasSuffix("." + destinationHost)
        }

        private func tryHarvest() {
            guard !done, let store = webView?.configuration.websiteDataStore.httpCookieStore else { return }
            // Read the URL on the calling (main) thread — the getAllCookies
            // completion carries no main-thread guarantee.
            let currentURL = webView?.url
            store.getAllCookies { [weak self] cookies in
                guard let self = self, !self.done else { return }
                // Need ALL THREE: the access-token JWT, the httpOnly validation
                // key, and the device id — on any *.wb.ru domain.
                var accessToken: HTTPCookie?
                var validationKey: HTTPCookie?
                var deviceID: HTTPCookie?
                for c in cookies {
                    let domain = c.domain.hasPrefix(".") ? c.domain : "." + c.domain
                    guard domain.hasSuffix(".wb.ru") else { continue }
                    if c.name == "wbid-sdk-access-token", !c.value.isEmpty { accessToken = c }
                    if c.name == "wbid-sdk-validation-key", !c.value.isEmpty { validationKey = c }
                    if c.name == "device_id", !c.value.isEmpty { deviceID = c }
                }
                guard let token = accessToken?.value,
                      let vkey = validationKey?.value,
                      let device = deviceID?.value else {
                    self.onStatus("Ожидаю завершения входа…")
                    return
                }
                guard Self.isBackOnDestination(currentURL) else {
                    // Cookies exist but the WB ID flow is still on screen —
                    // e.g. the "enter your name" profile step for a fresh
                    // number. Keep the sheet open until WB redirects back to
                    // chat.wb.ru; harvesting NOW would close the window
                    // mid-registration (user-caught 2026-10-22).
                    self.onStatus("Почти готово — завершите оставшиеся шаги входа (например, имя профиля). Окно закроется автоматически.")
                    return
                }
                // Expiry = the JWT's `exp` claim (~30 days) — that is what the
                // mint actually enforces server-side. Fall back to the earliest
                // cookie expiry, then to +30 days, if the token is not a
                // parseable JWT (defensive; it always is in practice).
                let fallback = Date().addingTimeInterval(30 * 24 * 3600)
                let cookieExpiry = [accessToken?.expiresDate ?? fallback,
                                    validationKey?.expiresDate ?? fallback,
                                    deviceID?.expiresDate ?? fallback].min() ?? fallback
                let expiry = WBSessionStore.jwtExpiry(token) ?? min(cookieExpiry, fallback)
                self.done = true
                self.stopPolling()
                var who = ""
                if let uid = WBSessionStore.jwtUserID(token) { who = " (id \(uid))" }
                self.onStatus("Вход выполнен ✓\(who)")
                DispatchQueue.main.async { self.onHarvested(token, vkey, device, expiry) }
            }
        }
    }
}

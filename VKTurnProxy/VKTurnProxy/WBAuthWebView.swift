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
/// session cookies and, once ALL appear, hand them back via `onResult`.
/// `wbid-sdk-validation-key` is HttpOnly, so it is only visible through
/// WKHTTPCookieStore.getAllCookies() (NOT document.cookie) — harvesting
/// happens here in Swift, not via injected JS.
struct WBAuthWebView: View {
    let onResult: (WBAuthResult) -> Void

    @State private var harvested = false
    @State private var statusText = "Войдите в WB по номеру телефона (код придёт в СМС)."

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
            // The trio appears only after the full login (phone + SMS)
            // completes; poll the cookie store until it does.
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

        private func tryHarvest() {
            guard !done, let store = webView?.configuration.websiteDataStore.httpCookieStore else { return }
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

// VKCallCreationGate.swift
//
// The ONE rule for the "Get VK call URL" control: whether it is enabled, and
// what the caption under it says when it is not.
//
// A VK call is created FROM the saved VK login — the remixsid + p pair the
// cookie-auth login harvests — and nothing else can stand in for it: the
// sign-in form inside VK's OAuth flow is broken (issue #69's finding), so the
// flow can only ever say "Continue as <existing user>". Started without the
// login it flashed an empty screen and ended in "VK did not recognise the
// saved login" — about a login that did not exist (the user's report,
// 2026-09-16). So the control is unavailable until a login is on record, and
// the caption says why and how.
//
// 🚨 The creds MODE is not the condition. It decides what the TUNNEL
// authenticates with; the call needs the LOGIN, which the VK Account Auth
// section harvests and keeps whether that mode is selected or not. The rule
// takes the saved login's expiry and nothing else, so the harness can drive it.

import Foundation

enum VKCallCreationGate {
    enum State: Equatable {
        case available
        case noLogin
        case loginExpired(Date)
    }

    static func state(loginExpiry: Date?, now: Date = Date()) -> State {
        guard let expiry = loginExpiry else { return .noLogin }
        return expiry > now ? .available : .loginExpired(expiry)
    }

    static func isAvailable(_ state: State) -> Bool {
        state == .available
    }

    /// The caption under the control: the reason it is unavailable and what to
    /// do about it, or nil when it is available.
    static func reason(_ state: State) -> String? {
        switch state {
        case .available:
            return nil
        case .noLogin:
            return "Недоступно: нет сохранённого входа в VK. Переключите режим на главном экране на VK и войдите (Настройки → Вход в VK); после этого режим можно переключить обратно — звонок создаётся из сохранённого входа."
        case .loginExpired:
            return "Срок сохранённого входа в VK истёк. Войдите заново в Настройках → Вход в VK (сначала переключите режим на главном экране на VK, потом переключите обратно)."
        }
    }
}

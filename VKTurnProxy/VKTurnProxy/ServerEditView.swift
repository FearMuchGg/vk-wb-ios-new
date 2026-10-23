// ServerEditView.swift
//
// Edit screen for a single named ServerProfile (M2). Reached from SettingsView
// via a NavigationLink. It edits a local `draft` copy and persists every change
// through ServerStore.update() (which projects onto the flat @AppStorage keys
// when the edited server is the active one). New / Copy / Delete manage the set;
// the last remaining server cannot be deleted.
//
// vkLink and VK account auth are GLOBAL (edited on SettingsView), not here.

import SwiftUI

struct ServerEditView: View {
    @ObservedObject private var store = ServerStore.shared
    @Environment(\.dismiss) private var dismiss
    @State private var draft: ServerProfile

    // Global (not per-server) — read only to compute the cookie-mode conn cap.
    @AppStorage("vkLink") private var vkLink = ""
    @AppStorage("VKAuth") private var vkAuthEnabled = false

    init(serverId: UUID) {
        let s = ServerStore.shared.servers.first { $0.id == serverId }
                ?? ServerStore.shared.activeServer
        _draft = State(initialValue: s)
    }

    // Mode <-> draft flags, mutually exclusive (mirrors serverModeBinding).
    private var mode: Binding<ServerMode> {
        Binding(
            get: {
                if draft.useCsqtt { return .csqtt }
                if draft.useWrapS { return .srtpWrapS }
                if draft.useWrapA { return .srtpWrapA }
                if draft.useSrtp { return .srtp }
                if draft.useWrap { return .srtpWrap }
                return .legacy
            },
            set: { m in
                draft.useCsqtt = (m == .csqtt)
                draft.useWrapS = (m == .srtpWrapS)
                draft.useWrapA = (m == .srtpWrapA)
                draft.useSrtp  = (m == .srtp)
                draft.useWrap  = (m == .srtpWrap)
                // csqtt binds the password to ONE device identity: mint it the
                // first time the mode is chosen and keep it from then on.
                if m == .csqtt && draft.csqttDeviceID.isEmpty {
                    draft.csqttDeviceID = UUID().uuidString
                }
                if m == .srtpWrapS && draft.clientID.isEmpty {
                    draft.clientID = UUID().uuidString
                }
                // Same idea for SRTP-WRAP-A's device ID, except a server
                // switched into WRAP-A on build ≤180 would have connected with
                // this install's single hidden App-Group ID — so adopt that one
                // while it is still unclaimed (keeps the WireGuard peer the
                // server already minted) and mint a fresh one otherwise.
                if m == .srtpWrapA && draft.deviceID.isEmpty {
                    draft.deviceID = store.unclaimedLegacyWrapADeviceID() ?? UUID().uuidString
                }
            }
        )
    }

    @ViewBuilder
    private func hint(_ issue: ConfigValidation.Issue?) -> some View {
        if let issue {
            Text(issue.message)
                .font(.caption)
                .foregroundColor(issue.severity == .error ? .red : .orange)
        }
    }

    // Cookie-mode connection cap (mirrors SettingsView), from the same helper
    // connect() clamps with, so the label always states what really happens.
    private var vkLinkLines: [String] {
        vkLink.split(whereSeparator: { $0.isNewline })
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
    }
    private var cookieConnCap: Int { TunnelConfig.cookieConnCap(callLinks: vkLinkLines.count) }
    private var connectionsUpperBound: Int {
        vkAuthEnabled ? max(cookieConnCap, draft.numConnections) : max(TunnelConfig.anonConnCap, draft.numConnections)
    }
    private var connectionsLabel: String {
        if vkAuthEnabled && draft.numConnections > cookieConnCap {
            return "Соединения: \(draft.numConnections) → \(cookieConnCap) (добавьте call-ссылки)"
        }
        if vkAuthEnabled { return "Соединения: \(draft.numConnections) (макс. \(cookieConnCap))" }
        return "Соединения: \(draft.numConnections)"
    }

    var body: some View {
        Form {
            Section("Имя сервера") {
                TextField("Имя сервера", text: $draft.serverName)
                    .disableAutocorrection(true)
            }

            Section("Транспорт") {
                // Proxy Server (peerAddress) applies to ALL modes — incl.
                // SRTP-WRAP-A, where it is the amurcanov DTLS server address
                // (only the WireGuard-keys section below is hidden in WRAP-A,
                // since those are minted server-side via GETCONF).
                TextField("Прокси-сервер (host:port)", text: $draft.peerAddress)
                    .autocapitalization(.none)
                    .disableAutocorrection(true)
                hint(ConfigValidation.peerAddress(draft.peerAddress))

                TextField("TURN-серверы (IP:port через запятую, необязательно)", text: $draft.turnServerOverride)
                    .autocapitalization(.none)
                    .disableAutocorrection(true)
                    .keyboardType(.numbersAndPunctuation)
                hint(ConfigValidation.turnOverride(draft.turnServerOverride))

                Picker("Режим сервера", selection: mode) {
                    ForEach(ServerMode.allCases) { m in Text(m.label).tag(m) }
                }

                // Mode-specific fields, grouped so the section stays under the
                // ViewBuilder 10-child limit.
                Group {
                    if mode.wrappedValue == .srtpWrap {
                        SecureField("WRAP-ключ (64 hex-символа)", text: $draft.wrapKeyHex)
                            .autocapitalization(.none).disableAutocorrection(true)
                        hint(ConfigValidation.wrapKeyHex(draft.wrapKeyHex))
                    }
                    if mode.wrappedValue == .srtpWrapA {
                        SecureField("Пароль сервера", text: $draft.wrapAPassword)
                            .autocapitalization(.none).disableAutocorrection(true)
                        hint(ConfigValidation.wrapAPassword(draft.wrapAPassword))
                        // The server keys the WireGuard peer it mints on this
                        // value, so changing it gets you a NEW tunnel IP.
                        TextField("Device ID", text: $draft.deviceID)
                            .autocapitalization(.none).disableAutocorrection(true)
                    }
                    if mode.wrappedValue == .csqtt {
                        SecureField("Пароль сервера", text: $draft.csqttPassword)
                            .autocapitalization(.none).disableAutocorrection(true)
                        hint(ConfigValidation.csqttPassword(draft.csqttPassword))
                        // The server binds an unbound password to this value;
                        // a second device on the same password is refused.
                        // Empty blocks Connect (ConfigValidation) — the id that
                        // goes out must be the one on screen, never a hidden
                        // fallback; onAppear below fills an empty one.
                        TextField("Device ID", text: $draft.csqttDeviceID)
                            .autocapitalization(.none).disableAutocorrection(true)
                        hint(ConfigValidation.csqttDeviceID(draft.csqttDeviceID, onEditScreen: true))
                        Text("В csqtt нет обмена ключами: пароль — единственный ключ туннеля, поэтому записанный сегодня трафик сможет расшифровать любой, кто узнает пароль позже (нет forward secrecy). У остальных режимов такого свойства нет.")
                            .font(.caption)
                            .foregroundColor(.orange)
                        // Build 438: the bounded relay write (pkg/csqtt/stall.go).
                        // Off is the write path of every build before it.
                        Toggle("Ограниченная запись через relay", isOn: $draft.csqttBoundedWrites)
                        Text("Relay, который перестал принимать байты, перезапускается через секунду, вместо того чтобы держать трафик всех соединений до срабатывания правила живости (35–60 с). Выкл.: запись ждёт столько, сколько ждёт её relay (поведение до сборки 438).")
                            .font(.caption)
                            .foregroundColor(.secondary)
                    }
                    if mode.wrappedValue == .srtpWrapS {
                        SecureField("WRAP-ключ (64 hex-символа)", text: $draft.wrapKeyHex)
                            .autocapitalization(.none).disableAutocorrection(true)
                        hint(ConfigValidation.wrapKeyHex(draft.wrapKeyHex))
                        Picker("Профиль обфускации", selection: $draft.obfProfile) {
                            Text("rtpopus").tag("rtpopus")
                            Text("rtpopus2").tag("rtpopus2")
                            Text("rtpopus3").tag("rtpopus3")
                        }
                        TextField("Client ID", text: $draft.clientID)
                            .autocapitalization(.none).disableAutocorrection(true)
                    }
                }

                Toggle("UDP-транспорт до TURN", isOn: $draft.useUDP)
                Stepper(connectionsLabel, value: $draft.numConnections, in: 1...connectionsUpperBound)
                Stepper("Пауза пула учётных данных: \(draft.credPoolCooldownSeconds) с",
                        value: $draft.credPoolCooldownSeconds, in: 30...600, step: 30)
            }

            // WireGuard keys/address are user-entered for Legacy / SRTP /
            // SRTP+WRAP / SRTP-WRAP-S. In SRTP-WRAP-A they are minted by the
            // server via GETCONF, and csqtt has no WireGuard at all (the server
            // hands out the tunnel IP and DNS), so hide the section in both.
            if mode.wrappedValue != .srtpWrapA && mode.wrappedValue != .csqtt {
                Section("WireGuard") {
                    SecureField("Приватный ключ (base64)", text: $draft.privateKey)
                        .autocapitalization(.none).disableAutocorrection(true)
                    hint(ConfigValidation.wgKey(draft.privateKey, label: "Приватный ключ", required: true))
                    TextField("Публичный ключ пира (base64)", text: $draft.peerPublicKey)
                        .autocapitalization(.none).disableAutocorrection(true)
                    hint(ConfigValidation.wgKey(draft.peerPublicKey, label: "Публичный ключ пира", required: true))
                    SecureField("Preshared-ключ (base64)", text: $draft.presharedKey)
                        .autocapitalization(.none).disableAutocorrection(true)
                    hint(ConfigValidation.wgKey(draft.presharedKey, label: "Preshared-ключ", required: false))
                    TextField("Адрес туннеля", text: $draft.tunnelAddress)
                        .autocapitalization(.none)
                    hint(ConfigValidation.tunnelAddress(draft.tunnelAddress))
                    TextField("DNS-серверы", text: $draft.dnsServers)
                        .autocapitalization(.none)
                    hint(ConfigValidation.dnsServers(draft.dnsServers))
                }
            }

            Section {
                Button {
                    draft = store.addNew()
                } label: { Label("Новый сервер", systemImage: "plus") }

                Button {
                    if let c = store.copy(draft.id) { draft = c }
                } label: { Label("Копировать сервер", systemImage: "doc.on.doc") }

                Button(role: .destructive) {
                    store.delete(draft.id)
                    dismiss()
                } label: { Label("Удалить сервер", systemImage: "trash") }
                    .disabled(store.servers.count <= 1)
            } footer: {
                Text("«Новый сервер» создаёт сервер с настройками по умолчанию. «Копировать» дублирует текущий. Последний сервер удалить нельзя. vkLink и вход в аккаунт VK задаются глобально (экран «Вход в VK»), а не для каждого сервера.")
            }
        }
        .dismissKeyboardOnDrag()
        // A csqtt server without a Device ID (a restored backup, an older
        // blob) gets a VISIBLE one here, so what connects is what is shown.
        // Cleared by hand it stays empty — and Connect stays blocked — until
        // this screen is opened again.
        .onAppear {
            if draft.useCsqtt && draft.csqttDeviceID.isEmpty {
                draft.csqttDeviceID = UUID().uuidString
            }
        }
        .navigationTitle(draft.serverName.isEmpty ? "Сервер" : draft.serverName)
        .navigationBarTitleDisplayMode(.inline)
        // Persist every edit through the store (projects onto the flat keys when
        // this is the active server). onChange does not fire on first render.
        .onChange(of: draft) { store.update($0) }
    }
}

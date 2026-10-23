// AdvancedView.swift
//
// The "Доп. настройки" screen, pushed from the app's bottom bar — it used to
// hide behind a row in Settings. Home for settings that are opt-in,
// experimental, or otherwise not part of the everyday flow: the Live Activity,
// the tunnel MTU, the DIRECT switch, the legacy-captcha fallback, the uplink
// pacer and the log's cadence.
//
// 🚨 Read reference: "SwiftUI pop rule" before adding anything here.
//
// This screen is PUSHED (bar → Доп. настройки), and writing an @AppStorage key
// from a pushed screen is harmless — re-rendering a pushed view does not
// disturb the navigation stack. What is NOT harmless is letting ContentView
// observe the same key: ContentView hosts the NavigationView, and any re-render
// of it tears down whatever is pushed. That is exactly how build 177 and
// GitHub #65 happened.
//
// So the rule for every key added here: declare it on THIS screen (and wherever
// it is consumed below the navigation links), never in ContentView. Consumers
// that are not views read it through UserDefaults.standard instead.
//
// 🎨 SHAPE: liquid glass, not a Form. Every feature is one card on
// `.ultraThinMaterial` — the same material the bottom bar is cut from — so the
// screen reads as one surface with the bar instead of a system table dropped
// into it. A card carries its OWN footer, which is why switches that share a
// consequence share a card and unrelated ones never do (the Logging switch
// shipped grouped under Diagnostics in build 230 and read as if the text
// described the wrong toggle).

import SwiftUI

struct AdvancedView: View {
    /// The DIRECT switch reads its state from the profile via TunnelManager;
    /// nothing here is @AppStorage, so the pop rule does not apply to it.
    @ObservedObject private var tunnel = TunnelManager.shared

    /// Live Activity master switch (GitHub issue #64). Default OFF — the feature
    /// is opt-in: it puts a persistent card on the Lock Screen and, on iOS 17+,
    /// controls that can disconnect the tunnel or switch servers from there.
    /// Deliberately NOT declared in ContentView (see the file header).
    @AppStorage("liveActivityEnabled") private var liveActivityEnabled = false

    /// Session clock in the COLLAPSED Dynamic Island. Default OFF because it is
    /// not free: the collapsed island is sized by its content and shares the top
    /// of the screen with the status bar, so a clock there costs one status-bar
    /// item. Same rule as above — declared HERE, never in ContentView.
    @AppStorage("liveActivityCompactClock") private var liveActivityCompactClock = false

    /// The uplink pacer, as a RATE in KiB/s where 0 means off — the same value
    /// the Go side stores, so the switch and the tunnel cannot disagree. Default
    /// OFF; see UplinkPace.swift for what it buys and what it costs. Declared
    /// HERE and nowhere near ContentView, per the file header.
    @AppStorage(UplinkPace.key) private var uplinkPaceKiB = UplinkPace.off

    /// Tunnel MTU. `TunnelMTU.automatic` (0) means "don't override", which is
    /// both the default and what every pre-209 install has — see TunnelMTU.swift
    /// for where the bounds come from. One key, not two: a separate "override?"
    /// boolean would be a second thing to keep in sync, in the backup as well.
    @AppStorage("tunnelMTU") private var tunnelMTU = TunnelMTU.automatic

    /// The switch is a view onto the sentinel: on = start from the standard
    /// 1280, off = back to automatic.
    private var mtuIsManual: Binding<Bool> {
        Binding(get: { tunnelMTU != TunnelMTU.automatic },
                set: { tunnelMTU = $0 ? TunnelMTU.standard : TunnelMTU.automatic })
    }

    /// Diagnostic: skip the captcha-free VK Calls path so credential fetching
    /// falls through to the legacy solver. Existed since build 149 but only
    /// reachable by hand-editing a backup; surfaced here in build 212 because a
    /// switch nobody can find is a switch nobody tests.
    @AppStorage("forceLegacyCaptcha") private var forceLegacyCaptcha = false

    /// Force the 1 s memstats cadence (build 229). Until now 1 s was reachable
    /// only by tripping an ALLOC-SPIKE — i.e. at moments the garbage collector
    /// picked, not the person measuring — which is why of three A/B logs taken
    /// on 2026-08-11 one had 1 s ticks over the burst, one over the dead gap
    /// between runs, and one had none. Same rule as the keys above: declared
    /// HERE, never in ContentView.
    @AppStorage("memstatsFastTicks") private var memstatsFastTicks = false

    var body: some View {
        ScrollView {
            VStack(spacing: 16) {
                GlassCard(
                    title: "Live Activity",
                    footer: "Показывает состояние подключения и активный сервер на экране блокировки и в Dynamic Island на iPhone 14 Pro и новее. На iOS 17+ появляются кнопки, чтобы отключиться и сменить сервер, не открывая приложение. Требуется iOS 16.2 или новее. По умолчанию выключено.\n\nВремя сессии в свёрнутом острове расширяет его, поэтому iOS скрывает часть строки состояния — на сотовой сети подпись типа сети, на Wi-Fi индикатор сигнала. На карточке экрана блокировки и в развёрнутом острове время показывается всегда, там для него есть место."
                ) {
                    Toggle("Включить", isOn: $liveActivityEnabled)
                        // Apply immediately rather than at the next status change:
                        // turning it OFF must remove a card that is on screen
                        // right now, and turning it ON should show one while the
                        // tunnel is already up. Requesting an activity needs the
                        // foreground, which is exactly where we are when the user
                        // taps this.
                        .onChange(of: liveActivityEnabled) { _ in
                            TunnelManager.shared.refreshLiveActivity()
                        }

                    Divider()

                    Toggle("Время сессии в свёрнутом острове", isOn: $liveActivityCompactClock)
                        // Nothing to configure while the feature itself is off,
                        // and a live switch that changes nothing invites a bug
                        // report.
                        .disabled(!liveActivityEnabled)
                        // The widget cannot read this key (separate process, no
                        // App Group), so it travels in ContentState — which means
                        // the card only changes on the next push. Force one now.
                        .onChange(of: liveActivityCompactClock) { _ in
                            TunnelManager.shared.refreshLiveActivity()
                        }
                }

                GlassCard(
                    title: "Туннель",
                    footer: "Размер самого крупного пакета, который несёт туннель. «Автоматически» использует \(TunnelMTU.standard); на серверах SRTP-WRAP-A «автоматически» означает значение самого сервера, а установка здесь его переопределяет.\n\nУменьшите его (попробуйте \(TunnelMTU.standard - 64)), если туннель подключается, но большие передачи замирают — это обычный признак того, что пакеты слишком велики для пути в сети.\n\nЭта настройка нужна, чтобы заставить работать сложную сеть, а не чтобы ускориться.\n\nДопустимый диапазон \(TunnelMTU.minimum)–\(TunnelMTU.maximum). Применяется при следующем подключении."
                ) {
                    Toggle("Задать MTU вручную", isOn: mtuIsManual)

                    // Shown only while manual: a disabled stepper displaying the
                    // sentinel would have to render "0", which is not a size.
                    if tunnelMTU != TunnelMTU.automatic {
                        Divider()
                        Stepper(value: $tunnelMTU, in: TunnelMTU.range, step: TunnelMTU.step) {
                            HStack {
                                Text("MTU")
                                Spacer()
                                Text("\(tunnelMTU)")
                                    .monospacedDigit()
                                    .foregroundColor(.secondary)
                            }
                        }
                    }
                }

                GlassCard(
                    title: "НАПРЯМУЮ",
                    footer: "Отправляет трафик этого устройства напрямую, пока соединения с VK остаются — поэтому возврат занимает мгновение вместо пересборки всего туннеля. Полезно для приложения или сайта, который отказывается работать через прокси.\n\nПереключение занимает около половины секунды, и один пакет может потеряться.\n\n⚠️ Пока это включено, защита «весь трафик через туннель» выключена: если туннель упадёт, трафик продолжит идти мимо него. Переподключение всегда возвращает обычный режим.\n\nДоступно только в состоянии «подключено»."
                ) {
                    Toggle("Пускать трафик мимо туннеля", isOn: Binding(
                        get: { tunnel.directMode },
                        set: { on in Task { await tunnel.setDirectMode(on, from: .advancedSwitch) } }
                    ))
                    .disabled(tunnel.directModeBusy || tunnel.status != .connected)

                    // 🚨 AN UNCONFIRMED CHANGE MUST NOT LOOK LIKE A SUCCESSFUL
                    // ONE. The switch is driven by the PROFILE, so it flips as
                    // soon as the profile is saved — before anything has
                    // confirmed that the routes followed. Without this row a lost
                    // acknowledgement is indistinguishable from success, and in
                    // the ON → OFF direction that means the UI claims the tunnel
                    // is protecting traffic that may still be going around it.
                    // Its own field, not the shared `errorMessage`: that one is
                    // about connecting and is cleared by unrelated flows.
                    // *(User-caught.)*
                    if let problem = tunnel.directModeError {
                        Label(problem, systemImage: "exclamationmark.triangle.fill")
                            .font(.footnote)
                            .foregroundColor(.red)
                    }
                }

                GlassCard(
                    title: "Исходящий канал",
                    footer: "Распределяет исходящий трафик этого устройства по соединениям с релеем вместо отправки пачками, чтобы собственный лимит скорости релея перестал его срезать.\n\nЗамерено здесь на 30 соединениях под реальным трафиком: исходящая 30 → 47 Мбит/с, потери пакетов на исходящем канале 2% → 0,06%, загрузка и пинг в простое не изменились. Цена — время отклика, пока исходящий канал загружен: примерно на 60 мс больше против примерно 470 мс, которые сотовая сеть этого телефона добавляет под той же нагрузкой.\n\nПо умолчанию выключено. Действует сразу, на уже подключённом туннеле."
                ) {
                    // 🎯 ONE Int KEY, NOT A BOOL, and the binding is what makes a
                    // rate look like a switch. The stored value IS the rate handed
                    // to Go, where 0 is literally how "off" is spelled — so there
                    // is no second value that can disagree with this one. A Bool
                    // key read back as an integer would mean 1 KiB/s.
                    Toggle("Сглаживать исходящий канал", isOn: Binding(
                        get: { uplinkPaceKiB != UplinkPace.off },
                        set: { uplinkPaceKiB = $0 ? UplinkPace.onKiB : UplinkPace.off }
                    ))
                    .onChange(of: uplinkPaceKiB) { _ in
                        // Applied to a running tunnel: the alternative is a
                        // reconnect, whose ~107 s thirty-connection ramp would be
                        // the price of flipping a switch. proxyConfig carries the
                        // same value, so a later reconnect keeps it.
                        TunnelManager.shared.applyUplinkPaceFromSettings()
                    }
                }

                GlassCard(
                    title: "Диагностика",
                    footer: "Пропускает путь без капчи, который использует VK Calls, поэтому получение кредов переходит на старый сценарий с решением капчи. Иначе этот механизм никогда не запускается — именно поэтому его трудно проверять.\n\nОставьте выключенным. При включении подключение идёт медленнее, может отказать там, где прежде проходило, а из-за повторных попыток капчу могут на время объявить отклонённой. Применяется при следующем подключении."
                ) {
                    Toggle("Принудительный старый путь капчи", isOn: $forceLegacyCaptcha)
                }

                GlassCard(
                    title: "Журнал",
                    footer: "Пишет строки о памяти и очередях раз в секунду вместо раза в десять секунд — такое разрешение нужно, чтобы увидеть, что происходит внутри одной секунды передачи. Действует сразу, на уже подключённом туннеле.\n\nОставьте выключенным для повседневного использования: журнал заполняется примерно в десять раз быстрее и начинает отбрасывать самые старые записи уже примерно через полсуток вместо нескольких. Включайте на время замера, потом выключайте."
                ) {
                    Toggle("Подробный журнал каждую секунду", isOn: $memstatsFastTicks)
                        // Pushed to a running tunnel instead of waiting for the
                        // next connect: the reason to reach for this is usually
                        // "the next few minutes are worth recording", and
                        // reconnecting to apply it would re-ramp 30 connections
                        // over ~107 s and record the ramp instead. proxyConfig
                        // carries the same value, so a later reconnect keeps the
                        // setting.
                        .onChange(of: memstatsFastTicks) { _ in
                            TunnelManager.shared.applyMemstatsFastTicks()
                        }
                }
            }
            .padding(.horizontal, 12)
            .padding(.top, 8)
            .padding(.bottom, 24)
        }
        .background(Color(.systemGroupedBackground).ignoresSafeArea())
        .navigationTitle("Доп. настройки")
        .navigationBarTitleDisplayMode(.inline)
    }
}

/// One feature, on glass: a small caps title, the switches that belong to it,
/// and its own footer.
///
/// `.ultraThinMaterial` is the system's own blur (iOS 15+, this target's
/// minimum), so the card follows light/dark without a hand-picked fill, and the
/// hairline keeps its edge visible over the grouped background the scroll view
/// carries. Same construction as the bottom bar, on purpose: one material for
/// both is what makes the screen and the bar look like one surface.
///
/// The footer is INSIDE the card, not a Form section footer, so a card can be
/// moved without dragging an explanation that belongs to another switch with
/// it — the failure that made build 230's Logging toggle read as Diagnostics'.
private struct GlassCard<Content: View>: View {
    let title: String
    let footer: String
    let content: Content

    /// An explicit builder initializer rather than `@ViewBuilder let content`:
    /// the attribute-on-a-stored-property form depends on a 5.4+ compiler
    /// behaviour this target does not pin, and an init that takes the closure
    /// cannot be misread by the next xcodebuild.
    init(title: String, footer: String, @ViewBuilder content: () -> Content) {
        self.title = title
        self.footer = footer
        self.content = content()
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(title.uppercased())
                .font(.system(size: 11, weight: .semibold))
                .kerning(0.6)
                .foregroundColor(.secondary)
                .padding(.leading, 6)

            VStack(alignment: .leading, spacing: 12) {
                content
            }
            .padding(16)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(.ultraThinMaterial,
                        in: RoundedRectangle(cornerRadius: 20, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 20, style: .continuous)
                    .strokeBorder(Color.primary.opacity(0.08), lineWidth: 0.5)
            )
            .shadow(color: .black.opacity(0.06), radius: 10, y: 3)

            if !footer.isEmpty {
                Text(footer)
                    .font(.caption2)
                    .foregroundColor(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.horizontal, 6)
            }
        }
    }
}

<table>
<tr>
<td width="120">

<img src="icon.png" width="96">

</td>
<td>

# WKB TURN

</td>
</tr>
</table>

---

Приложение для iOS, разработанное в исследовательских и образовательных целях, которое реализует туннель (VPN) между клиентским устройством и сервером. 

Для построения туннеля могут быть использованы несколько разновидностей протоколов, общей частью которых является работа через [TURN relay](https://www.rfc-editor.org/info/rfc8656/). По умолчанию используются relay [ВКонтакте](https://vk.com), но можно задать другой TURN relay (или несколько) в настройках. Использование TURN relay как промежуточного звена позволяет приложению работать в том числе в условиях фильтрации трафика в корпоративной сети или у сотового провайдера.

## Установка

Загрузите приложение TestFlight из AppStore на устройство, затем откройте на нем [ссылку](https://testflight.apple.com/join/ANm6cmDv). 

Так же, возможна самостоятельная загрузка IPA файла из раздела [Releases](https://github.com/anton48/vk-turn-proxy-ios/releases) на устройство. Но сначала потребуется подписать IPA сертификатом **платного** эккаунта разработчика ([это требование Apple для работы с VPN](https://developer.apple.com/help/account/reference/supported-capabilities-ios)). При загрузке такого IPA файла на устройство само подключение будет рабочим, но не будет работать статистика, сохранение TURN credentials и профайла, а логи будут очень ограниченными. При подписке сертификатом от бесплатного эккаунта приложение работать не будет.

## Сборка через GitHub Actions (unsigned IPA)

В этом форке есть готовый workflow `.github/workflows/ios-build.yml`. Залейте репозиторий на GitHub — сборка запустится сама (push в `main`, pull request или вручную из вкладки Actions).

Что делает workflow на macOS-раннере:

1. `go build ./...` + `go vet` — быстрая проверка Go-части;
2. собирает `WireGuardTURN.xcframework` (`make -C WireGuardBridge xcframework`) — Go-рантайм компилируется дважды (устройство + симулятор) с патчем GOROOT на монотонные таймеры;
3. ставит `xcodegen` и генерирует `VKTurnProxy.xcodeproj` из `project.yml` (сам проект в git не коммитится);
4. `xcodebuild` с `CODE_SIGNING_ALLOWED=NO` — без подписи, без Apple Developer-аккаунта;
5. упаковывает `Payload/VKTurnProxy.app` в **`VKTurnProxy-unsigned.ipa`** и выкладывает как артефакт `VKTurnProxy-unsigned-ipa-<CFBundleVersion>` (сейчас 453; Retention 30 дней). Номер сборки печатается в логе workflow и в логе самого приложения (`startTunnel called (build N)`) — по нему удобно сопоставлять скачанный IPA с присланным логом;
6. **блокирующая проверка** — в обоих бинарях (приложение и `PacketTunnel.appex`) ищутся строки фикса WB-релея (`refused the permission toward the peer`, `the seeded credential names ONE relay`, `WB seed carries`). Если фикса нет, workflow падает и IPA не публикуется: без него туннель молча не поднимается на релеях, которые принимают Allocate и отказывают в permission.

Дальше скачайте артефакт из вкладки **Actions → ios-build → Artifacts** и подпишите его своим сертификатом — Sideloadly, eSign, Feather, `codesign` и т.п.

**App Group указывать не нужно.** `group.com.vkturnproxy.app` принадлежит официальной команде, и выдавшая вам сертификат команда выдать его не может — поэтому приложение больше не просит его вслепую, а читает свою подпись и берёт ту группу, которая реально выдана (`VKTurnProxy/VKTurnProxy/AppGroup.swift`). Это работает и для официальной сборки (у неё есть наша группа), и для переподписанной (у неё есть группы подписанта). Раньше переподписанная сборка теряла логи, кэш кредов и профиль капчи — теперь не теряет.

## Режим WB (Wildberries Chat)

Рядом с VK-авторизацией в Настройках есть секция **WB Account Auth** — альтернативный способ получения TURN-кредов через звонки WB Chat (`chat.wb.ru`), см. [wbcreds](pkg/wbcreds/wbcreds.go) и корневой [wb-turn-creds](../README.md).

Как это работает:

- включаете тумблер **Use WB account auth**, входите по номеру телефона (код придёт в СМС) во встроенном браузере — сессия (~30 дней) сохраняется только в Keychain, никогда не попадает в бэкапы и providerConfiguration;
- указываете **Callee ID** — id второго аккаунта WB: каждое получение кредов — это реальный короткий звонок ему, который сразу отменяется (приходит «пропущенный»; отвечать не нужно). Звонить самому себе нельзя — API вернёт `400 caller and callee must differ`;
- креды временные (~3 часа) и кэшируются в App Group (`creds-pool.json`, отдельный режим `wb` — не смешивается с anon/cookie), обновляются по мере надобности — без кэша каждый слот соединений означал бы пропущенный звонок;
- при отклонении сессии сервером (401) туннель останавливается с понятной ошибкой «WB-сессия отклонена или истекла» — нужно войти заново;
- релеи WB (`176.101.92.167:3478` и т.п.) подставляются автоматически из ответа API — переопределение TURN-серверов из настроек в этом режиме не применяется. **Важно:** не каждый релей из ответа WB релеит наружу. `176.101.92.168` и `.169` успешно выдают Allocate на те же креды, но на `CreatePermission` к пиру отвечают `403`, поэтому пул перебирает адреса (`.167` — измеренный рабочий — идёт первым), помечает отказавший релей и оставляет креду, а не выбрасывает её: раньше такой 403 считался «мёртвыми кредами», слот инвалидировался, приложение шло за новым мином (это реальный пропущенный звонок) и получало тот же релей — туннель не поднимался вообще.

Режимы взаимоисключающие: включение WB выключает VK-авторизацию (и наоборот); когда WB выключен, приложение работает как раньше — через анонимные звонки VK или cookie-режим.

## Документация

[Как это работает](https://github.com/anton48/vk-turn-proxy-ios/blob/main/docs/setup.md#как-это-работает)

[Что необходимо для работы](https://github.com/anton48/vk-turn-proxy-ios/blob/main/docs/setup.md#что-необходимо-для-работы)

[Режимы работы](https://github.com/anton48/vk-turn-proxy-ios/blob/main/docs/setup.md#режимы-работы)

[Настройки приложения](https://github.com/anton48/vk-turn-proxy-ios/blob/main/docs/setup.md#настройки-клиентского-приложения)

[Автоматические ссылки](https://github.com/anton48/vk-turn-proxy-ios/blob/main/docs/setup.md#автоматические-ссылки)

[Backup/Restore](https://github.com/anton48/vk-turn-proxy-ios/blob/main/docs/setup.md#backuprestore)

[Капча](https://github.com/anton48/vk-turn-proxy-ios/blob/main/docs/setup.md#капча)

[Ответы на частые вопросы, решение проблем](https://github.com/anton48/vk-turn-proxy-ios/blob/main/docs/setup.md#ответы-на-частые-вопросы-решение-проблем)

## Credits

Based on [vk-turn-proxy](https://github.com/cacggghp/vk-turn-proxy) by [cacggghp](https://github.com/cacggghp).

## License

[GNU General Public License v3.0](LICENSE) (GPL-3.0) — as a derivative of [vk-turn-proxy](https://github.com/cacggghp/vk-turn-proxy) (GPL-3.0).

Files that carry an `SPDX-License-Identifier` header are additionally available under the license named there (e.g. MIT); the project as a whole is GPL-3.0.

# wb-turn-creds

Получение TURN-кредов из звонков WB Chat (мессенджер Wildberries, chat.wb.ru) на Go. Сделано для работы через TURN под белыми списками, например вместе с [vk-turn-proxy](https://github.com/anton48/vk-turn-proxy-ios) вместо кредов VK.





## Что это за TURN

- P2P-звонки в WB Chat идут через coturn `176.101.92.167:3478` (udp/tcp), realm `wb-stream-turn-1.wb.ru`.
- Релеит на любые внешние IP.
- Под белыми списками адрес доступен (проверял на мобильном интернете, когда обычные сайты не открывались).
- Креды временные: username `<unix_expiry>:<userId>`, живут ~3 часа.
- На одни креды с одного IP открыл 309 аллокаций, лимита (486) не увидел.
- `176.101.92.168` и `.169` в ответе идут как stun, но аллокации на них с теми же кредами тоже открываются (релеят ли наружу — не проверял).

## Как получить креды

1. `POST https://chat.wb.ru/api/vcs/v1/p2p/calls:initiateCall`

   ```json
   {"calleeId": "<id другого аккаунта>", "callType": "CALL_TYPE_AUDIO", "idempotencyKey": "<uuid4>"}
   ```

   В ответе `rtcConfig.iceServers[]`, там запись `turn:176.101.92.167:3478?...` с `username` и `credential`.
2. Сразу `POST .../calls:cancelCall` с `{"callId": "...", "expectedVersion": "1"}`. Креды после отмены остаются рабочими.

Самому себе звонить нельзя (`400 caller and callee must differ`), случайным id тоже (`403 permission denied`). Нужен второй аккаунт WB, ему при каждом получении кредов приходит короткий пропущенный. Отвечать не надо.

## Авторизация

Нужны три куки chat.wb.ru после входа по номеру телефона:

| кука | поле в session.json |
|---|---|
| `wbid-sdk-access-token` | `access_token` (JWT, живёт ~30 дней) |
| `wbid-sdk-validation-key` (httpOnly) | `validation_key` |
| `device_id` | `device_id` |

Токен шлётся как `Authorization: Bearer ...`, а `wbid-sdk-validation-key` и `device_id` в `Cookie`.

**Важно:** в JWT есть claim `validation_key` = sha256 от куки `wbid-sdk-validation-key`. Если куку не слать, API работает минут 15 после активности браузера, а потом отвечает `401 {"message":"Token validation failed","code":16}`. С кукой работает стабильно.

Refresh токена (`POST /oauth-bff/api/v1/token`, `grantType: refresh_token`), пока токен жив, у меня отдавал 401. Как он ведёт себя ближе к истечению, не проверял. На крайний случай можно просто заново войти.

## Использование

```go
s := wbcreds.Session{AccessToken: "...", ValidationKey: "...", DeviceID: "..."}
cr, err := wbcreds.New(s).Fetch(ctx, "<calleeId>")
// cr.Address = "176.101.92.167:3478", cr.Username, cr.Password, cr.Expires
```

Обновлять креды стоит примерно раз в 2,5 часа.

Как встроить в iOS-приложение: [INTEGRATION.md](INTEGRATION.md).

CLI для проверки:

```
cp session.example.json session.json   # вписать свои куки
go run ./cmd/wbcreds -session session.json -callee <id> -test 20
go run ./cmd/wbcreds -session session.json -whoami   # свой id
```

`-test N` открывает N аллокаций на полученных кредах.

## Проверено

- Windows: форк turnrelay + sing-box (TUN) → TURN WB → сервер vk-turn-proxy (`-srtp`) → WireGuard. По кабелю ~25 Мбит/с вниз при 16 аллокациях.
- iPhone, приложение vk-turn-proxy: креды WB подставлены вручную через fullbackup (`turn_pool.creds` + TURN server override `176.101.92.167:3478`). Все 30 conn поднялись, под белыми списками работают Telegram и сайты. Сервер и транспорт без изменений, не хватает только автоматического получения кредов в приложении.

## Не коммитьте

`session.json` — это доступ к вашему аккаунту WB.

## Лицензия

MIT

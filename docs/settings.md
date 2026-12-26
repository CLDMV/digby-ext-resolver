# Settings, time servers and status

Nothing is sent yet: rummage has no way for an extension to send DNS questions (CLDMV/rummage#1192), so the resolver reports `ready: false` with the reason `network`.

## The policy

One record of the type `resolver-policy`. Where there is none, the defaults apply.

| Field | Values | Default |
|---|---|---|
| `mode` | `recursive`, `forward` | `recursive` |
| `forward.to` | a list of `{ address, port, outside, tls }` | empty |
| `forward.fallback` | `false` (going on without the forwarders isn't built) | `false` |
| `validation` | `on`, `permissive`, `off` | `on` |
| `minimise` | `true`, `false` | `true` |
| `ipv6` | `auto`, `on`, `off` | `auto` |
| `timeout` | 200 to 4000 ms | 1500 |
| `reachable` | up to 16 addresses | empty |
| `limit.total` | 100 to 1500 | 1500 |
| `limit.memory` | 8 to 512 MiB, in bytes | 32 MiB |

A field that isn't known is refused. A record that can't be used, or a second record, leaves the resolver unready (`policy`). When the record can't be read, the last policy stays in use and it is read again after 5 seconds, doubling to a minute.

The list of forwarders is judged only in the mode `forward`. It has to pass `resolver.forward.test` when the list, the mode or the checking changes.

## Who may change what

The permission `digby.resolver.edit` covers writing the record, `resolver.flush` and `resolver.forward.test`. Who may set the time servers, rummage decides.

`resolver.resolve` and `resolver.listeners.*` are for the server extension. After the resolver starts again, the server has to pass its listeners again.

## Time servers

`resolver.time.set({ servers, interval })` tells rummage and stores the list. An empty list switches the checks off. At the start the stored list is passed on, or the defaults (`time.cloudflare.com`, `time.google.com`, `time.nist.gov`, every 6 hours) where none is stored. Where the stored list can't be read, rummage is told nothing.

The app has to grant `time.configure` to this extension:

```js
surfaces: { "@cldmv/rummage": { "time.configure": ["@cldmv/digby-ext-resolver"] } }
```

When Digby's time moves by more than five minutes against the machine's steady clock, what was learnt is forgotten once. That happens when a root signature proves the machine's clock wrong, when the machine's clock is set, after a long sleep, or after months of drift.

## Status

`resolver.status()` shows everybody whether it works: `mode`, `ready`, `reason`, `intercepted`, `redirected`, `anchors`, `root`, `clock`. The health extension also gets `algorithms`, `families`, `fault`, `forward`, `memory`, `ranges`, `running` and `time`. A person with the permission also gets `bogus` and `hidden`, which name what people looked up.

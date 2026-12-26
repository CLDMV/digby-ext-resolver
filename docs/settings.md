# Settings, time servers and status

Nothing is sent yet: rummage has no way for an extension to send DNS questions (CLDMV/rummage#1192), so the resolver reports `ready: false` with the reason `network`.

## The policy

One record of the type `resolver-policy`. Where there is none, the defaults apply.

| Field | Values | Default |
|---|---|---|
| `mode` | `recursive`, `forward` | `recursive` |
| `forward.to` | a list of `{ address, port, outside, tls }` | empty |
| `forward.fallback` | `true`, `false`. `true` only in the mode `forward` with every forwarder encrypted: look names up itself while all of them are down ([forwarders.md](forwarders.md#when-all-of-them-are-down)) | `false` |
| `validation` | `on`, `permissive`, `off` | `on` |
| `minimise` | `true`, `false` | `true` |
| `ipv6` | `auto`, `on`, `off` | `auto` |
| `timeout` | 200 to 4000 ms | 1500 |
| `reachable` | up to 16 addresses | empty |
| `limit.total` | 100 to 1500 | 1500 |
| `limit.memory` | 8 to 512 MiB, in bytes | 32 MiB |

A field that isn't known is refused. A record that can't be used, or a second record, leaves the resolver unready (`policy`). When the record or the setting `privateRanges` can't be read, the last value stays in use and it is read again after 5 seconds, doubling to a minute; `status` gives the reason `store`.

The list of forwarders is judged only in the mode `forward`. It has to pass `resolver.forward.test` when the list, the mode or the checking changes.

## Entries for one domain

Records of the type `resolver-trust`, one per name. What they do is described in [trust.md](trust.md#an-administrators-entries-for-one-domain).

| Field | Values |
|---|---|
| `name` | a full name with its final dot, not the root |
| `kind` | `unchecked` (the check is off) or `keys` |
| `note` | free text |
| `from`, `until` | `unchecked` only, in seconds. Digby sets `from` itself when the entry is saved. `until` is after it, by 7 days at most |
| `sample` | `unchecked` only: a name at or below `name`, or null |
| `keys` | `keys` only: 1 to 8 lines, each a DS record as `tag algorithm digest-type hex`, or a whole DS or DNSKEY record of that name. Algorithms Digby can check, digest types 2 and 4, no revoked key |

To change an entry's kind, empty the other kind's fields. There are at most 64 entries. Saving one needs a running resolver (`stopped` otherwise), for Digby's time. Until the entries have been read once, the resolver is unready (`policy`); when they can't be read later, the last ones stay in use.

## Who may change what

The permission `digby.resolver.edit` covers writing the record and the entries, `resolver.flush` and `resolver.forward.test`. A caller that may only read is refused all three, an administrator's read-only key too. Who may set the time servers, rummage decides.

`resolver.resolve` and `resolver.listeners.*` are for the server extension. After the resolver starts again, the server has to pass its listeners again. `resolver.listeners.own()` gives a function for the queries that arrive, `(bytes, from)`, another one after each start; the server takes it again before it passes the listeners.

## Time servers

`resolver.time.set({ servers, interval })` tells rummage and stores the list. An empty list switches the checks off. At the start the stored list is passed on, or the defaults (`time.cloudflare.com`, `time.google.com`, `time.nist.gov`, every 6 hours) where none is stored. Where the stored list can't be read, rummage is told nothing.

`servers` has to be given. When the list can't be stored, the call fails and rummage gets back what it had: its list, and the interval if this extension had set it, otherwise the app's. Where another extension has changed the time servers since, the list comes back with the app's interval, since rummage doesn't say which one it had.

`status().time.problem` says why the stored servers aren't in use: `missing` (rummage has no time service), `unreadable`, `refused` (the app gave no grant, or rummage took the stored list for wrong), `unsaved` (storing failed and rummage couldn't be put back).

The app has to grant `time.configure` to this extension:

```js
surfaces: { "@cldmv/rummage": { "time.configure": ["@cldmv/digby-ext-resolver"] } }
```

When Digby's time jumps by more than five minutes against the machine's steady clock, what was learnt is forgotten once. That happens when a root signature proves the machine's clock wrong, when the machine's clock is set, after a long sleep, or after months of drift. A machine whose clock is before the date of the built-in root file stands at that date until its clock or a root signature passes it: that is no jump.

## A key of the root

While Digby knows none of the root's keys, an administrator can enter one with `resolver.anchors.add({ key })`; [the root's keys](root-keys.md) says what is checked. A refusal names the field `key` and says why: `line`, `known`, `unclear` (Digby can't say yet whether it needs one), `unread` (the stored keys can't be read), `unanswered`, `absent`, `unsigned`, `revoked`, `clock` or `full`. No read-only key and no AI connection may do it. `resolver.anchors.noted()` takes away the note on a key that was taken over; it is refused with `unread` too.

`resolver.anchors.fetch()` asks IANA's file for the key at once, with the same permission. It answers with the key that was taken, or refuses with `known` (Digby knows the root's keys), `unclear` (it can't say yet), `web` (no way to ask), `early` (the root's keys were seen less than 60 days ago), `wait` (less than a minute since the last request), `unread`, `expired` or `soon` (IANA's certificate by the machine's clock), `unreachable`, `file`, `none` (no key in the file counts), or what trying the key said.

## Status

`resolver.status()` shows everybody whether it works: `mode`, `ready`, `reason`, `intercepted`, `redirected`, `anchors`, `root`, `clock`. With all forwarders down `forward.fallback` holds `state` and `since` (Unix seconds): `on` (Digby looks names up itself), `waiting` (no root server answers either) or `off` (encrypted forwarders, and the setting is off). It is null while a forwarder can be used. In `waiting` and `off`, `ready` is false with the reason `down`. Where forwarders in the home know names of their own, a person with the permission also gets `homes`: for each domain of the house its `name`, `address` and `port`. The health extension also gets `algorithms`, `families`, `fault`, `forward`, `keys`, `memory`, `ranges`, `running` and `time`. `keys` holds what is wrong with the stored keys of the root (`stored`, `full`) and, until it has been noted, the key that was taken over: `taken` with `tag`, `at` and `by`. Once there is something to say about asking IANA, they get `takeover`: `running`, `at` and `next` (Unix seconds) and `reason`. A person with the permission also gets `bogus` and `hidden`, which name what people looked up. Where there are entries for single domains, the health extension and such a person get `trust`: for each its `name`, `kind`, `until` and, when the stored record can't be read, why in `damaged`.

`clock` holds `state` and `root` (the start of the newest root signature), and what a time server measured: `offset` in seconds, positive when the machine is ahead, `servers`, `since`, `ask` (an administrator has to decide) and `by` (`digby` or `person`, when the difference is in use). A person with the permission also gets `clock.rescued`: the last names of time servers that were answered while the clock was wrong, each with `name` and `at`. See [the clock](clock.md).

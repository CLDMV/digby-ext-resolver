# `resolver` extension

> Resolver — built on @cldmv/rummage.

| | |
|---|---|
| **id** | `resolver` |
| **node half** | `src/api/resolver/` → `ext.<app>.resolver.*` |
| **renderer half** | `src/view/resolver/` (composed; folder presence opts in) |
| **required** | no |
| **activation** | `onStartup` |
| **soft deps** | — |

## What it does

The extension is meant to answer DNS questions for Digby by walking down from the root servers, or by asking a forwarder, and to check the answers with DNSSEC. None of that is built yet: so far the package holds its limits, the seam to the DNS codec and the helpers its tests will use.

It needs the wire extension (`@cldmv/digby-ext-wire`), which holds the DNS codec. The manifest requires it, and the boot is refused without it.

## Tests without a network

`tests/helpers/exchange.mjs` stands in for the network, on the fake clock of `tests/helpers/clock.mjs`. A test says what each server does, runs the code, and compares `net.calls` with what should have been sent.

```js
import { createClock } from "./helpers/clock.mjs";
import { createExchange } from "./helpers/exchange.mjs";

const clock = createClock();
const net = createExchange({ clock });
net.silent("203.0.113.5");
net.udp.answer("198.51.100.7", (data) => Uint8Array.of(...data, 1));

const ask = (address) =>
	net.udp({ entry: "recursion", to: { address, port: 53 }, data: Uint8Array.of(9), timeout: 800, match: () => true });

const lost = ask("203.0.113.5").catch((err) => err.code);
await clock.run(800);
await lost; // "timeout"
(await ask("198.51.100.7")).data; // Uint8Array [9, 1]
(await ask("198.51.100.8").catch((err) => err.code)); // "unreachable": no rule for it
net.calls.map((call) => [call.to.address, call.ended]);
// [["203.0.113.5", "timeout"], ["198.51.100.7", "answer"], ["198.51.100.8", "unreachable"]]
```

The other rules are `net.tcp.answer`, `net.refuse`, `net.fail`, `net.forge`, `net.delay` and `net.hold`; the file's own comments describe them.

## The sectional layout

Both halves are slothlet trees mounted at `ext.<app>.resolver` — the node tree on the
ext-host, the view tree on the renderer's composed instance. Sibling leaves reach each other
through `self`; other extensions reach you through `self.ext.<app>.<slug>.*` (permission-
gated); shared non-leaf code lives in `src/lib/` (directly importable, shared across
instances). Remember the EXTENT RULE: `self`/scoped bindings only dereference inside a call
that entered through the composed api — capture what a stored closure needs during
`activate()`/your render (`context.own` is your own composed node, handed to you).

## Public API

What `context.extensions.get("resolver")` returns. Document each method.

## Commands

`manifest.contributes.commands` — list each id + what it does.

## Contributes

Views (with target slots), settings, action types, source types.

## Settings

`manifest.settings` — id, type, default, what it controls.

## Notes / gotchas

Anything non-obvious.

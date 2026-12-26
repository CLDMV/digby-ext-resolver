# The clock

DNSSEC signatures have a start and an end, so a machine whose clock is wrong can't check them: names stop being answered. Digby keeps its own time for these dates. It never sets the machine's clock, and it never asks a time server itself.

## What the time comes from

- **The machine's clock.** Where it is right, Digby's time is the machine's time.
- **The root's signature.** The record that starts the internet's root is signed anew about twice a day. Digby's time is never before the start of the newest such signature it has found good, plus the time since. It needs no time server.
- **rummage's time service.** The time servers and their interval are in the settings. rummage asks them in the background; Digby reads what they reported. Time answers aren't signed, so Digby judges each difference of more than 5 minutes itself.

No question ever waits for the time.

## What is corrected by itself

A difference is used only when the time it gives lies between the start of the newest root signature and its end.

| The machine's clock is | Corrected by itself |
|---|---|
| off by up to 5 minutes | yes |
| behind by up to 3 hours | yes |
| behind by more | yes, and dropped again after a day unless the root's signature confirms it. It does when it shows that the clock is behind, and only up to 14 hours after its start. Where the root's records come from a forwarder, up to 14 hours need no confirmation |
| ahead | yes, when Digby has seen a root signature before, or one that hasn't ended yet by the machine's clock |

A difference of more than 5 minutes needs two time servers that agree. One is enough when its time lies no more than 14 hours after the start of the root signature, and the root's records came from the root's own servers.

The day for a confirmation starts with the first such correction. What the time servers say in between starts no new one, only a jump of the machine's clock does.

## What isn't, and the button

Digby asks an administrator when only one server reports the difference, when nothing confirmed a correction forward within a day, and at the very first start of a machine that is more than about 13 days ahead.

- `resolver.clock.accept({ offset })` takes the difference shown, in seconds.
- `resolver.clock.refuse({ offset })` drops it.
- `resolver.clock.clear()` takes either back.

Only an administrator can press these. The word holds for this one difference, over restarts, until the clock is right again or `clear`. It never puts the time before the root's signature or after its end. If the difference shown has changed by more than 5 minutes in the meantime, the press is refused.

## The states

| `state` | Meaning |
|---|---|
| `right` | nothing to correct |
| `root` | the root's signature shows that the clock is behind |
| `wrong` | the root's signature has ended by the machine's clock |
| `corrected` | a difference of more than 5 minutes is in use |
| `doubt` | the time servers report a difference that isn't used |
| `unused` | checking is off |

## A jump

When the machine's clock is set, or the machine sleeps, the difference measured before is dropped at once. rummage measures again shortly after; until then the machine's clock counts, or the root's signature.

## The time servers' own names

A clock that is a week out makes the signatures of the time servers' names fail as well, and then nothing would ever put the time right. So for the names in the list of time servers, and for those alone, Digby is less strict about dates. When the usual check of such a name fails, it looks once more and takes a signature that was in date at some moment between the start of the newest root signature and Digby's time. Where the root's signature shows the clock to be behind, that moment may be up to 14 hours after its start.

- Everything else is checked as usual: a wrong signature still fails, and so does one that ended before the root signature began.
- Such an answer is never shown as checked (`authenticated` is false) and is good for a minute at most: Digby's cache doesn't lengthen it and doesn't serve it once it has run out.
- Nothing learnt on the way is remembered, so no other question is less strict for it. Nor does this second look use what the usual check remembers, except for one thing: that a private zone of yours is signed. It then asks the public DNS for that zone's DS once more.
- A name that a listed name points to (a CNAME) is covered in that one answer, not when it is asked by itself.
- It applies only with checking on, and only once the root's record has been seen since Digby started.

An administrator sees the last five names answered this way in `clock.rescued`.

## The first correction

Where Digby is the machine's own DNS server, the time servers' names can't be looked up through it until it has started, so the first correction can take some minutes. A time server listed by address avoids that.

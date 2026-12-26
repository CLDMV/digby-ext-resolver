/**
 * @fileoverview What `status` shows to whom (design 11.2). Everybody sees whether it works; the health extension's own work also how;
 * a person who may change the settings also which names were refused, which shows what people looked up.
 */

const HEALTH = "@cldmv/digby-ext-health";

/**
 * Which view a caller gets.
 * @param {{ kind: string, module?: string } | null} principal `self.host.principal()`
 * @param {boolean} permitted does the person hold the permission
 * @returns {"everybody" | "health" | "admin"}
 */
export function viewer(principal, permitted) {
	if (permitted) return "admin";
	return principal?.kind === "extension" && principal.module === HEALTH ? "health" : "everybody";
}

/**
 * @param {object} full the resolver's `status()`, or undefined where none runs
 * @param {{ problem: string|null, stale: boolean }} beside why the stored time servers aren't in use; whether the policy or the
 *   private ranges couldn't be read since their last change
 * @param {"everybody" | "health" | "admin"} who from `viewer`
 */
export function view(full = {}, { problem, stale }, who) {
	const { root, anchors, clock } = full;
	const out = {
		mode: full.mode ?? null,
		ready: full.ready === true,
		reason: full.reason ?? (stale ? "store" : null),
		intercepted: root?.intercepted === true,
		redirected: root?.redirected ?? [],
		anchors: anchors?.anchors ?? [],
		root: anchors === undefined ? null : { state: anchors.state, since: anchors.since, reason: anchors.reason },
		clock: {
			state: full.validation === "off" ? "unused" : (clock?.state ?? null),
			root: clock?.root ?? null,
			// What a time server measured, and whether it is for an administrator to say.
			offset: clock?.offset ?? null,
			servers: clock?.servers ?? null,
			since: clock?.since ?? null,
			ask: clock?.ask === true,
			by: clock?.by ?? null
		}
	};
	if (who === "everybody") return out;
	Object.assign(out, {
		algorithms: full.algorithms ?? { unsupported: [] },
		// With the setting off nothing goes over IPv6: that it "rests" would be the wrong word.
		families: full.families && full.ipv6 === "off" ? { ...full.families, 6: "off" } : (full.families ?? null),
		fault: full.fault ?? 0,
		forward: full.forward ?? null,
		memory: full.memory ?? null,
		// What is wrong with the stored keys of the root, and whether there was no room for a new one.
		// And a key of the root that was taken over by hand or from IANA, until an administrator has noted it.
		keys: { stored: anchors?.stored ?? null, full: anchors?.full === true, ...(anchors?.taken && { taken: anchors.taken }) },
		ranges: full.ranges ?? null,
		running: full.running ?? 0,
		// What came of asking IANA for the root's new key, only once there is something to say.
		...(full.takeover && { takeover: full.takeover }),
		// The entries for single domains, only where there are any.
		...(full.trust && { trust: full.trust }),
		time: { problem }
	});
	if (who === "health") return out;
	return {
		...out,
		// The names of time servers that were answered while the clock was wrong.
		clock: { ...out.clock, rescued: clock?.rescued ?? [] },
		bogus: full.bogus ?? { inside: [], outside: [] },
		// Names of the household that only a forwarder in the home knows: for the administrator alone.
		...(full.homes && { homes: full.homes }),
		hidden: full.where?.hidden ?? []
	};
}

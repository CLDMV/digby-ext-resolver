/**
 * @fileoverview The composed suites' host: the package with its store, and a stand-in for the way to send, over the signed tree of
 * helpers/tree.mjs with a forwarder. No packet leaves: the stand-in answers, and every time server is one the harness is told of.
 */

import { composeTestHost } from "@cldmv/rummage/testing";
import { UUID } from "@cldmv/rummage/uuid";
import { createTree } from "./tree.mjs";
import { behind, tree } from "./resolving.mjs";

export const FWD = "10.0.10.1";
export const LISTEN = "10.0.10.53";
export const JOB = "digby-ext-resolver.turn";

export const ADMIN = Object.freeze({ sub: "p_ada", email: "ada@example.com", deviceId: "d_ada", isAdmin: true, roles: [] });
export const PERSON = Object.freeze({ sub: "p_bo", email: "bo@example.com", deviceId: "d_bo", isAdmin: false, roles: [] });

export const DEFAULTS = Object.freeze(["time.cloudflare.com", "time.google.com", "time.nist.gov"]);
export const OWN_SERVERS = Object.freeze(["ntp.example.com"]);

/** Timers that never fire, so no time check is ever made. */
const still = { setTimeout: () => ({ unref() {} }), clearTimeout() {} };

/** A way to send that answers as the tree's servers do, the forwarder among them. */
export function standIn() {
	const clock = {
		now: () => performance.now(),
		wall: () => Math.floor(Date.now() / 1000),
		timers: { set: (fn, ms) => setTimeout(fn, ms), clear: (timer) => clearTimeout(timer) }
	};
	return createTree(behind(tree(), FWD), { clock }).exchange;
}

/** @param {object} [options] more for composeTestHost, and `grant: false` for an app that names nobody for the time servers */
export async function compose({ grant = true, ...more } = {}) {
	const t = await composeTestHost({
		ext: new URL("../..", import.meta.url),
		packages: ["@cldmv/rummage-ext-store", "@cldmv/rummage-ext-store-driver-sqlite"],
		app: "digby",
		store: "sqlite",
		actions: { observe: true, transactions: true, effects: true },
		surfaces: grant ? { "@cldmv/rummage": { "time.configure": ["@cldmv/digby-ext-resolver"] } } : null,
		clock: { timers: still, known: [...DEFAULTS, ...OWN_SERVERS] },
		...more
	});

	/** Two turns of the job: one that may be under way, and one that sees every mark. */
	t.tick = async () => {
		await t.scheduler.run(JOB);
		await t.scheduler.run(JOB);
	};
	t.status = (who = null) => (who === null ? t.api.resolver.status() : t.actions.act("resolver.status", [], who));
	/** The package's own module that holds the resolver, as the leaves see it. */
	t.live = (fn) => t.run(async () => fn(await import("../../src/lib/live.mjs")));
	/** Listeners, a way to send and a first turn: a set runs. */
	t.started = async (exchange = standIn()) => {
		await t.live(({ use }) => use(exchange));
		await t.api.resolver.listeners.set({ listeners: [{ address: LISTEN, port: 53 }] });
		await t.tick();
		return exchange;
	};
	t.save = (fields, who = ADMIN) => t.as(who).invoke("records.apply", { recordType: "resolver-policy", op: "create", id: UUID.TB().toString(), fields });
	t.change = (id, fields, who = ADMIN) => t.as(who).invoke("records.apply", { recordType: "resolver-policy", op: "update", id, fields });
	t.remove = (id, who = ADMIN) => t.as(who).invoke("records.apply", { recordType: "resolver-policy", op: "delete", id });
	t.rows = () => t.storage.raw.prepare("SELECT id, data FROM store__records WHERE record_type = 'resolver-policy' AND deleted_at IS NULL").all();
	return t;
}

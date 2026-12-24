/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/helpers/codec.mjs
 *	@Date: 2026-12-23T20:40:00-08:00 (1798087200)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-23T20:40:00-08:00 (1798087200)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview The REAL wire codec for this package's suites: the wire extension's api tree, composed eagerly through slothlet the
 * way the ext-host composes it, and captured into this package's seam with `setWire`. The guard refuses a stand-in, so a suite that
 * imports this file cannot degrade to shape-only answers.
 */

import { createRequire } from "node:module";
import path from "node:path";
import { setWire } from "../../src/lib/codec.mjs";

const req = createRequire(import.meta.url);
const wireRoot = path.dirname(req.resolve("@cldmv/digby-ext-wire/package.json"));
// This package declares no slothlet dependency; resolve it the way rummage does (its own copy).
const slothlet = (await import(createRequire(req.resolve("@cldmv/rummage/package.json")).resolve("@cldmv/slothlet"))).default;
const api = await slothlet({ base: path.join(wireRoot, "src", "api"), mode: "eager" });

// A stand-in answers rdata.encode with text; the real codec answers wire bytes (an A's address is four octets).
const probe = api.wire.rdata.encode(api.wire.constants.type().A, { address: "10.0.10.1" });
if (!(probe instanceof Uint8Array) || probe.length !== 4 || probe[0] !== 10 || probe[3] !== 1) {
	throw new Error(`codec helper: the captured surface is not the wire codec (rdata.encode answered ${probe})`);
}
setWire(api.wire);

/** The composed wire surface (`self.wire` as a consumer sees it). */
export const wire = api.wire;

/**
 * @fileoverview May the caller change how names are looked up? The one place that says so.
 */

/**
 * Passes who holds the permission and may change anything at all. The permission alone lets an administrator through whose key may
 * only read: rummage refuses such a caller's writes itself, but emptying the memory or sending test questions writes nothing.
 * @param {object} host `self.host`
 * @param {string} where what is asked for, for the refusal's text
 * @returns {Promise<void>} rejects with rummage's answer
 */
export async function editor(host, where) {
	await host.permissions.require("digby.resolver.edit", where);
	if (!(await host.edit.allowed())) throw host.errors.answer("read-only", `${where}: refused: the caller is read-only`);
}

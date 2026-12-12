import { AssertionError } from "ayy";
import { afterEach, describe, expect, it, vi } from "vitest";
import { default_sql, int8_to_number } from "./util.js";

describe("int8_to_number", () => {
	it("converts each form in which a postgres.js pool may return a bigint", () => {
		expect(int8_to_number("1234")).toBe(1234);
		expect(int8_to_number(1234)).toBe(1234);
		expect(int8_to_number(1234n)).toBe(1234);
		expect(int8_to_number("-9007199254740991")).toBe(-9007199254740991);
	});

	it("throws on a value that a number cannot represent exactly", () => {
		expect(() => int8_to_number("9007199254740992")).toThrow(AssertionError);
		expect(() => int8_to_number(2n ** 53n)).toThrow(AssertionError);
		expect(() => int8_to_number("1.5")).toThrow(AssertionError);
		expect(() => int8_to_number("9007199254740991.4")).toThrow(AssertionError);
		expect(() => int8_to_number(1.5)).toThrow(AssertionError);
	});

	it("throws on a value that is not the text of a decimal integer", () => {
		for (const value of ["", " ", " 1", "1 ", "+1", "0x1F", "1e3", "1.000", "one"]) {
			expect(() => int8_to_number(value)).toThrow(AssertionError);
		}
		expect(() => int8_to_number(null as unknown as string)).toThrow(AssertionError);
	});
});

/**
 * The queue_timeout of a pool that default_sql() makes; the pool connects only for a query,
 * so nothing needs to listen at the URI.
 * @param uri the DATABASE_URI
 * @param env_timeout the PGQUEUE_TIMEOUT, or undefined to leave it unset
 */
async function queue_timeout_for(uri: string, env_timeout?: string): Promise<number> {
	vi.stubEnv("DATABASE_URI", uri);
	vi.stubEnv("PGQUEUE_TIMEOUT", env_timeout);
	const sql = default_sql();
	const timeout = sql.options.queue_timeout;
	await sql.end();
	return timeout;
}

describe("default_sql", () => {
	afterEach(() => {
		vi.unstubAllEnvs();
	});

	it("makes a pool whose requests wait at most 10 seconds for a connection", async () => {
		expect(await queue_timeout_for("postgres://u@localhost/db")).toBe(10);
	});

	it("takes queue_timeout from DATABASE_URI or PGQUEUE_TIMEOUT instead, as postgres.js would", async () => {
		expect(await queue_timeout_for("postgres://u@localhost/db?queue_timeout=30")).toBe(30);
		expect(await queue_timeout_for("postgres://u@localhost/db", "0")).toBe(0);
		expect(await queue_timeout_for("postgres://u@localhost/db?queue_timeout=5", "0")).toBe(5);
	});
});

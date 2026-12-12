import { AssertionError } from "ayy";
import type { Sql } from "postgres";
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
 * The parsed options of a pool that default_sql() makes; the pool connects only for a query,
 * so nothing needs to listen at the URI.
 * @param uri the DATABASE_URI
 * @param env_timeout the PGQUEUE_TIMEOUT, or undefined to leave it unset
 */
async function options_for(uri: string, env_timeout?: string): Promise<Sql["options"]> {
	vi.stubEnv("DATABASE_URI", uri);
	vi.stubEnv("PGQUEUE_TIMEOUT", env_timeout);
	const sql = default_sql();
	const options = sql.options;
	await sql.end();
	return options;
}

describe("default_sql", () => {
	afterEach(() => {
		vi.unstubAllEnvs();
	});

	it("makes a pool whose requests wait at most 10 seconds for a connection", async () => {
		expect((await options_for("postgres://u@localhost/db")).queue_timeout).toBe(10);
	});

	it("takes queue_timeout from DATABASE_URI or PGQUEUE_TIMEOUT instead, as postgres.js would", async () => {
		expect((await options_for("postgres://u@localhost/db?queue_timeout=30")).queue_timeout).toBe(30);
		expect((await options_for("postgres://u@localhost/db", "0")).queue_timeout).toBe(0);
		expect((await options_for("postgres://u@localhost/db?queue_timeout=5", "0")).queue_timeout).toBe(5);
	});

	it("takes the database name from the path or from the dbname query parameter", async () => {
		expect((await options_for("postgres://u@localhost/db")).database).toBe("db");
		expect((await options_for("postgres://u@localhost/?dbname=qdb")).database).toBe("qdb");
		expect((await options_for("postgresql:///?host=%2Ftmp&dbname=qdb")).database).toBe("qdb");
		expect((await options_for("postgres://u@localhost/db?dbname=qdb")).database).toBe("qdb");
	});

	it("throws on a URI that names no database", () => {
		for (const uri of ["postgres://u@localhost", "postgres://u@localhost/", "postgres://u@localhost/?dbname="]) {
			vi.stubEnv("DATABASE_URI", uri);
			expect(() => default_sql()).toThrow("DATABASE_URI: missing database name");
		}
	});
});

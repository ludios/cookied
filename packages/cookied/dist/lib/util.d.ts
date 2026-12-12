import { type Sql } from "postgres";
export declare function env(name: string): string;
export declare function throw_if_gt1<T>(rows: ReadonlyArray<T>): ReadonlyArray<T>;
export declare function get_one_row<T>(rows: ReadonlyArray<T>): T;
/**
 * The value of a PostgreSQL int8 column (also called bigint; 8 bytes, not 8 bits), as a
 * postgres.js pool returns it: decimal text by default, or a number or a JavaScript
 * BigInt if the application has configured the pool to parse int8 columns that way.
 */
export type Int8 = string | number | bigint;
/**
 * @param int8 the value of a PostgreSQL int8 column
 * @returns the same integer as a number
 * @throws AssertionError if `int8` is not an integer within ±Number.MAX_SAFE_INTEGER;
 *   a string must consist of decimal digits with an optional leading "-"
 */
export declare function int8_to_number(int8: Int8): number;
export declare function dbg<T>(obj: T): T;
/**
 * Convenience factory for applications: create a postgres.js pool on the database
 * that the DATABASE_URI environment variable names. Called explicitly so that merely
 * importing this module does nothing when DATABASE_URI is unset.
 *
 * DATABASE_URI is a "postgres:" or "postgresql:" URI, which postgres.js parses as
 * libpq does. Its `host` query parameter may name the directory containing a socket,
 * as in pg_tmp's "postgresql:///test?host=%2Ftmp%2Fephemeralpg.Xha6ii". It must name
 * a database, in its path or in its `dbname` query parameter; postgres.js prefers the
 * `dbname` query parameter when both are present.
 *
 * Idle connections don't keep the process alive (by the `unref_sockets` option of the
 * ludios/postgres fork of postgres.js), so a server can exit by itself after it stops
 * taking requests, without ending the pool. A connection with a query in flight, or one
 * reserved by sql.begin or sql.reserve, still keeps the process alive; the connection
 * of sql.listen, between notifications, does not.
 *
 * A request (a query, sql.begin, or sql.reserve) that no connection can take for more than
 * 10 seconds rejects with QUEUE_TIMEOUT, unsent. So a pool whose connections are all held by
 * stuck transactions or reservations fails new requests instead of hanging them for good.
 * A connection can't take a request while sql.begin or sql.reserve holds it, while it has
 * max_pipeline queries in flight, or while it is still opening. A query that the pool has
 * sent on a connection, behind a stuck one, isn't limited by this (statement_timeout can
 * limit it). A queue_timeout in DATABASE_URI or in PGQUEUE_TIMEOUT takes the place of the 10.
 *
 * @returns the pool, of at most 50 connections; `end()` it to close its connections
 */
export declare function default_sql(): Sql;

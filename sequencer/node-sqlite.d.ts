declare module "node:sqlite" {
  export type SQLInputValue = null | number | bigint | string | Uint8Array;
  export type SQLOutputValue = null | number | bigint | string | Uint8Array;

  export interface DatabaseSyncOptions {
    open?: boolean;
    readOnly?: boolean;
    enableForeignKeyConstraints?: boolean;
    enableDoubleQuotedStringLiterals?: boolean;
    timeout?: number;
  }

  export interface StatementResultingChanges {
    changes: number | bigint;
    lastInsertRowid: number | bigint;
  }

  export class StatementSync {
    all(...params: SQLInputValue[]): Record<string, SQLOutputValue>[];
    get(...params: SQLInputValue[]): Record<string, SQLOutputValue> | undefined;
    run(...params: SQLInputValue[]): StatementResultingChanges;
    iterate(...params: SQLInputValue[]): IterableIterator<Record<string, SQLOutputValue>>;
    setAllowBareNamedParameters(enabled: boolean): void;
    setAllowUnknownNamedParameters(enabled: boolean): void;
    setReturnArrays(enabled: boolean): void;
    setReadBigInts(enabled: boolean): void;
    readonly sourceSQL: string;
    readonly expandedSQL: string;
  }

  export class DatabaseSync {
    constructor(path: string, options?: DatabaseSyncOptions);
    close(): void;
    exec(sql: string): void;
    open(): void;
    prepare(sql: string): StatementSync;
    readonly isOpen: boolean;
    readonly isTransaction: boolean;
  }

  export const constants: {
    SQLITE_CHANGESET_OMIT: number;
    SQLITE_CHANGESET_REPLACE: number;
    SQLITE_CHANGESET_ABORT: number;
    SQLITE_CHANGESET_DATA: number;
    SQLITE_CHANGESET_NOTFOUND: number;
    SQLITE_CHANGESET_CONFLICT: number;
    SQLITE_CHANGESET_CONSTRAINT: number;
    SQLITE_CHANGESET_FOREIGN_KEY: number;
  };
}

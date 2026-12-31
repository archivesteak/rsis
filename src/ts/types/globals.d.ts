// ============================================================================
// Standalone Ambient Globals (`noLib: true` & Standard `lib.es2022` Compatible)
// ============================================================================

declare global {
  // Minimal TypeScript intrinsic interfaces and runtime globals required when
  // `"noLib": true` is enabled, written using mergeable `interface` + `var`
  // declarations so the exact same `rsis.d.ts` also passes `skipLibCheck: false`
  // alongside standard `lib.es2022` (and `dom`).

  interface Boolean {}
  interface BooleanConstructor {
    <T>(value?: T): boolean;
  }
  var Boolean: BooleanConstructor;

  interface Function {}
  interface CallableFunction extends Function {}
  interface NewableFunction extends Function {}
  interface IArguments {}

  interface Number {
    toString(radix?: number): string;
  }
  interface NumberConstructor {
    (value?: any): number;
  }
  var Number: NumberConstructor;

  interface Object {
    toString(): string;
  }
  interface ObjectConstructor {
    keys(o: object): string[];
    values<T>(o: { readonly [s: string]: T }): T[];
    values(o: {}): any[];
    entries<T>(o: { readonly [s: string]: T }): [string, T][];
    entries(o: {}): [string, any][];
    fromEntries<T = any>(
      entries: RsisIterable<readonly [string | number | symbol, T]>,
    ): { [k: string]: T };
    fromEntries(entries: RsisIterable<readonly any[]>): any;
    assign<T extends {}, U>(target: T, source: U): T & U;
    assign<T extends {}, U, V>(target: T, source1: U, source2: V): T & U & V;
    assign(target: object, ...sources: any[]): any;
  }
  var Object: ObjectConstructor;

  interface RegExp {}

  interface Error {
    name: string;
    message: string;
  }
  interface ErrorConstructor {
    new (message?: string): Error;
    (message?: string): Error;
  }
  var Error: ErrorConstructor;

  interface Symbol {}
  interface SymbolConstructor {
    readonly iterator: unique symbol;
  }
  var Symbol: SymbolConstructor;

  interface RsisIteratorYieldResult<TYield> {
    done?: false;
    value: TYield;
  }
  interface RsisIteratorReturnResult<TReturn> {
    done: true;
    value: TReturn;
  }
  interface RsisIterator<T> {
    next(): RsisIteratorYieldResult<T> | RsisIteratorReturnResult<any>;
  }
  interface RsisIterable<T> {
    [Symbol.iterator](): RsisIterator<T>;
  }

  // Inherited index signatures avoid TS2374 duplicate-index-signature errors when
  // merged with `lib.es5.d.ts`, while providing indexing under `"noLib": true`.
  interface RsisStringIndex {
    readonly [index: number]: string;
  }
  interface RsisArrayIndex<T> {
    [n: number]: T;
  }
  interface RsisReadonlyArrayIndex<T> {
    readonly [n: number]: T;
  }

  interface String extends RsisStringIndex, RsisIterable<string> {
    readonly length: number;
    toString(): string;
    toLowerCase(): string;
    toUpperCase(): string;
    trim(): string;
    trimStart(): string;
    trimEnd(): string;
    includes(searchString: string, position?: number): boolean;
    startsWith(searchString: string, position?: number): boolean;
    endsWith(searchString: string, endPosition?: number): boolean;
    replace(searchValue: string, replaceValue: string): string;
    replaceAll(searchValue: string, replaceValue: string): string;
    split(separator: string, limit?: number): string[];
    indexOf(searchString: string, position?: number): number;
    slice(start?: number, end?: number): string;
    substring(start: number, end?: number): string;
    /** Compile-time config evaluation only. */
    repeat(count: number): string;
    /** Compile-time config evaluation only. */
    charAt(pos: number): string;
    /** Compile-time config evaluation only. */
    padStart(maxLength: number, fillString?: string): string;
    /** Compile-time config evaluation only. */
    padEnd(maxLength: number, fillString?: string): string;
  }
  interface StringConstructor {
    (value?: any): string;
  }
  var String: StringConstructor;

  interface Array<T> extends RsisArrayIndex<T>, RsisIterable<T> {
    length: number;
    toString(): string;
    push(...items: T[]): number;
    pop(): T | undefined;
    /** Compile-time config evaluation only. */
    shift(): T | undefined;
    /** Compile-time config evaluation only. */
    unshift(...items: T[]): number;
    join(separator?: string): string;
    includes(searchElement: T, fromIndex?: number): boolean;
    /** Compile-time config evaluation only. */
    indexOf(searchElement: T, fromIndex?: number): number;
    /** Compile-time config evaluation only. */
    slice(start?: number, end?: number): T[];
    /** Compile-time config evaluation only. */
    concat(...items: (T | ReadonlyArray<T>)[]): T[];
    /** Compile-time config evaluation only. */
    reverse(): T[];
    /** Compile-time config evaluation only. */
    sort(compareFn?: (a: T, b: T) => number): this;
    /** Compile-time config evaluation only. */
    flat<U>(this: readonly (readonly U[] | U)[]): U[];
    /** Compile-time config evaluation only. */
    map<U>(callbackfn: (value: T, index: number, array: T[]) => U, thisArg?: any): U[];
    /** Compile-time config evaluation only. */
    flatMap<U>(
      callback: (value: T, index: number, array: T[]) => U | ReadonlyArray<U>,
      thisArg?: any,
    ): U[];
    /** Compile-time config evaluation only. */
    filter<S extends T>(
      predicate: (value: T, index: number, array: T[]) => value is S,
      thisArg?: any,
    ): S[];
    filter(predicate: (value: T, index: number, array: T[]) => unknown, thisArg?: any): T[];
    /** Compile-time config evaluation only. */
    find<S extends T>(
      predicate: (value: T, index: number, obj: T[]) => value is S,
      thisArg?: any,
    ): S | undefined;
    find(predicate: (value: T, index: number, obj: T[]) => unknown, thisArg?: any): T | undefined;
    /** Compile-time config evaluation only. */
    findIndex(predicate: (value: T, index: number, obj: T[]) => unknown, thisArg?: any): number;
    /** Compile-time config evaluation only. */
    reduce(
      callbackfn: (previousValue: T, currentValue: T, currentIndex: number, array: T[]) => T,
    ): T;
    reduce(
      callbackfn: (previousValue: T, currentValue: T, currentIndex: number, array: T[]) => T,
      initialValue: T,
    ): T;
    reduce<U>(
      callbackfn: (previousValue: U, currentValue: T, currentIndex: number, array: T[]) => U,
      initialValue: U,
    ): U;
    /** Compile-time config evaluation only. */
    some(predicate: (value: T, index: number, array: T[]) => unknown, thisArg?: any): boolean;
    /** Compile-time config evaluation only. */
    every<S extends T>(
      predicate: (value: T, index: number, array: T[]) => value is S,
      thisArg?: any,
    ): this is S[];
    every(predicate: (value: T, index: number, array: T[]) => unknown, thisArg?: any): boolean;
  }
  interface ArrayConstructor {
    isArray(arg: any): arg is any[];
  }
  var Array: ArrayConstructor;

  interface ReadonlyArray<T> extends RsisReadonlyArrayIndex<T>, RsisIterable<T> {
    readonly length: number;
    toString(): string;
    join(separator?: string): string;
    includes(searchElement: T, fromIndex?: number): boolean;
    indexOf(searchElement: T, fromIndex?: number): number;
    slice(start?: number, end?: number): T[];
    concat(...items: (T | ReadonlyArray<T>)[]): T[];
    flat<U>(this: readonly (readonly U[] | U)[]): U[];
    map<U>(callbackfn: (value: T, index: number, array: readonly T[]) => U, thisArg?: any): U[];
    flatMap<U>(
      callback: (value: T, index: number, array: readonly T[]) => U | ReadonlyArray<U>,
      thisArg?: any,
    ): U[];
    filter<S extends T>(
      predicate: (value: T, index: number, array: readonly T[]) => value is S,
      thisArg?: any,
    ): S[];
    filter(predicate: (value: T, index: number, array: readonly T[]) => unknown, thisArg?: any): T[];
    find<S extends T>(
      predicate: (value: T, index: number, obj: readonly T[]) => value is S,
      thisArg?: any,
    ): S | undefined;
    find(
      predicate: (value: T, index: number, obj: readonly T[]) => unknown,
      thisArg?: any,
    ): T | undefined;
    findIndex(predicate: (value: T, index: number, obj: readonly T[]) => unknown, thisArg?: any): number;
    reduce(
      callbackfn: (
        previousValue: T,
        currentValue: T,
        currentIndex: number,
        array: readonly T[],
      ) => T,
    ): T;
    reduce(
      callbackfn: (
        previousValue: T,
        currentValue: T,
        currentIndex: number,
        array: readonly T[],
      ) => T,
      initialValue: T,
    ): T;
    reduce<U>(
      callbackfn: (
        previousValue: U,
        currentValue: T,
        currentIndex: number,
        array: readonly T[],
      ) => U,
      initialValue: U,
    ): U;
    some(
      predicate: (value: T, index: number, array: readonly T[]) => unknown,
      thisArg?: any,
    ): boolean;
    every<S extends T>(
      predicate: (value: T, index: number, array: readonly T[]) => value is S,
      thisArg?: any,
    ): this is readonly S[];
    every(
      predicate: (value: T, index: number, array: readonly T[]) => unknown,
      thisArg?: any,
    ): boolean;
  }

  interface TemplateStringsArray extends ReadonlyArray<string> {
    readonly raw: readonly string[];
  }

  function parseInt(string: string, radix?: number): number;

  interface Math {
    floor(x: number): number;
    ceil(x: number): number;
    round(x: number): number;
    trunc(x: number): number;
    abs(x: number): number;
    min(...values: number[]): number;
    max(...values: number[]): number;
  }
  var Math: Math;

  interface JSON {
    parse(text: string): any;
    stringify(value: any): string;
  }
  var JSON: JSON;

  interface Console {
    log(...data: any[]): void;
    info(...data: any[]): void;
    warn(...data: any[]): void;
    error(...data: any[]): void;
  }
  var console: Console;

  var process: {
    readonly env: { readonly [key: string]: string | undefined };
  };

  /** Compile-time defines passed via `-D SYM=VAL` / `TsEvalOptions.defines`. */
  var RSIS_DEFINES: { readonly [key: string]: string | undefined };
}

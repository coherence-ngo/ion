declare const Buffer: {
  alloc(size: number): any;
  concat(chunks: readonly any[]): any;
  from(value: string | ArrayBuffer | ArrayBufferView, encoding?: string): any;
  isBuffer(value: unknown): boolean;
};

declare const process: {
  argv: string[];
  env: Record<string, string | undefined>;
  pid: number;
  kill(pid: number, signal: number): void;
  once(event: "SIGINT" | "SIGTERM", listener: () => void): void;
  off(event: "SIGINT" | "SIGTERM", listener: () => void): void;
  exitCode?: number;
  stderr: { write(value: string): void };
};

interface ImportMeta {
  readonly url: string;
}

declare function setTimeout(callback: () => void, milliseconds: number): unknown;
declare function clearTimeout(timeout: unknown): void;

interface AbortSignal {
  readonly aborted: boolean;
  addEventListener(type: "abort", listener: () => void, options?: { once?: boolean }): void;
  removeEventListener(type: "abort", listener: () => void): void;
}

declare class AbortController {
  readonly signal: AbortSignal;
  abort(): void;
}

declare module "node:crypto" {
  export function createHash(name: string): any;
  export function createPrivateKey(options: unknown): any;
  export function createPublicKey(options: unknown): any;
  export function randomBytes(size: number): any;
  export function sign(algorithm: null, data: any, key: any): any;
  export function verify(algorithm: null, data: any, key: any, signature: any): boolean;
}

declare module "node:fs" {
  export const constants: {
    O_RDONLY: number;
    O_NOFOLLOW: number;
  };

  export interface Dirent {
    name: string;
    isFile(): boolean;
    isSymbolicLink(): boolean;
  }

  export interface FSWatcher {
    close(): void;
    on(event: "error", listener: (error: unknown) => void): this;
  }

  export function existsSync(path: string): boolean;
  export function watch(
    path: string,
    options: { persistent?: boolean },
    listener: (eventType: string, filename: string | null) => void,
  ): FSWatcher;
}

declare module "node:fs/promises" {
  export function chmod(path: string, mode: number): Promise<void>;
  export function lstat(path: string): Promise<any>;
  export function mkdir(path: string, options?: unknown): Promise<void>;
  export function open(path: string, flags: string | number, mode?: number): Promise<any>;
  export function opendir(path: string): Promise<{
    [Symbol.asyncIterator](): AsyncIterator<import("node:fs").Dirent>;
    close(): Promise<void>;
  }>;
  export function readFile(path: string): Promise<any>;
  export function readdir(path: string, options?: unknown): Promise<any[]>;
  export function rename(oldPath: string, newPath: string): Promise<void>;
  export function stat(path: string): Promise<any>;
  export function unlink(path: string): Promise<void>;
}

declare module "node:http" {
  export function createServer(handler: (request: any, response: any) => void): any;
  export function request(url: string, options: unknown, handler: (response: any) => void): any;
}

declare module "node:module" {
  export function createRequire(url: string): (path: string) => unknown;
}

declare module "node:path" {
  export function dirname(path: string): string;
  export function join(...paths: string[]): string;
  export function resolve(...paths: string[]): string;
}

declare module "node:url" {
  export function fileURLToPath(url: unknown): string;
}

declare module "node:util" {
  export function isDeepStrictEqual(left: unknown, right: unknown): boolean;
}

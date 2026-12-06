import { access, constants, lstat, readFile, stat } from "node:fs/promises";
import path from "node:path";
import { execCommand } from "@getpaseo/plugin/server";
import {
  balanceToneFromRemaining,
  hashAccountKey,
  toneFromUsedPct,
  unavailable,
  usedPctOf,
  windowFromUsedPct,
  type UsageAccount,
  type UsageBalance,
  type UsageDetail,
  type UsageReport,
  type UsageScope,
  type UsageWindow,
} from "@getpaseo/plugin/server/usage";
import { z } from "zod";

const ACCOUNT_KEY_PATTERN = /^[A-Za-z0-9._-]{1,128}$/;
const COMMAND_TIMEOUT_MS = 15_000;
const COMMAND_MAX_BUFFER_BYTES = 256 * 1024;
const MAX_AUTH_FILE_BYTES = 64 * 1024;
const MAX_KNOWN_LABELS = 100;
const MAX_ERROR_LENGTH = 200;
const DATA_NAMESPACES = ["maple-agent", "maple-agent-prod", "maple-agent-dev"] as const;

const HTTP_401_PATTERN = /\b(?:http(?:\/\d(?:\.\d)?)?\s+|status(?:\s+code)?[:\s]+)401\b/i;
const HTTP_403_PATTERN = /\b(?:http(?:\/\d(?:\.\d)?)?\s+|status(?:\s+code)?[:\s]+)403\b/i;
const ANSI_ESCAPE_PATTERN = /\u001b\[[0-?]*[ -/]*[@-~]/g;
const CONTROL_CHAR_PATTERN = /[\u0000-\u001f\u007f]/g;
const SECRET_REDACTION_PATTERNS: readonly RegExp[] = [
  /\bBearer\s+[A-Za-z0-9._~+/=-]+/gi,
  /\bAuthorization\s*:\s*[^\s,;]+(?:\s+[^\s,;]+)?/gi,
  /\b(?:access_token|refresh_token|session_id|api_key|token)\s*[:=]\s*["']?[^\s"',;}{]+["']?/gi,
  /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
];

const SUBPROCESS_ENV_ALLOWLIST = [
  "PATH",
  "HOME",
  "USERPROFILE",
  "USER",
  "LOGNAME",
  "LANG",
  "LC_ALL",
  "LC_CTYPE",
  "TERM",
  "TZ",
  "TMPDIR",
  "TEMP",
  "TMP",
  "XDG_DATA_HOME",
  "XDG_CONFIG_HOME",
  "XDG_CACHE_HOME",
  "XDG_STATE_HOME",
  "XDG_RUNTIME_DIR",
  "DBUS_SESSION_BUS_ADDRESS",
  "SECURITYSESSIONID",
  "APPDATA",
  "LOCALAPPDATA",
  "SYSTEMROOT",
  "COMSPEC",
  "PATHEXT",
  "WINDIR",
  "SSL_CERT_FILE",
  "SSL_CERT_DIR",
  "NIX_SSL_CERT_FILE",
  "HTTP_PROXY",
  "HTTPS_PROXY",
  "NO_PROXY",
  "http_proxy",
  "https_proxy",
  "no_proxy",
] as const;

export const mapleUsageInputSchema = z
  .object({
    storePath: z.string().min(1),
    expectedAccountId: z.string().min(1).optional(),
    home: z.string().min(1).optional(),
    xdgDataHome: z.string().min(1).optional(),
    xdgConfigHome: z.string().min(1).optional(),
    appData: z.string().min(1).optional(),
    localAppData: z.string().min(1).optional(),
  })
  .strict();

export type MapleUsageInput = z.infer<typeof mapleUsageInputSchema>;

const mapleBalanceUnitSchema = z.enum(["usd", "credits", "requests", "tokens"]);

const mapleCliUsageSchema = z
  .object({
    account: z
      .object({
        id: z.string().min(1).nullish(),
        email: z.string().min(1).nullish(),
      })
      .passthrough()
      .nullish(),
    plan: z
      .object({
        name: z.string().min(1).nullish(),
        product_name: z.string().min(1).nullish(),
        key: z.string().min(1).nullish(),
        group: z.string().min(1).nullish(),
        is_subscribed: z.boolean().nullish(),
        subscription_status: z.string().min(1).nullish(),
      })
      .passthrough()
      .nullish(),
    observed_at: z.string().min(1).nullish(),
    windows: z
      .array(
        z
          .object({
            id: z.string().min(1),
            label: z.string().min(1),
            short_label: z.string().nullish(),
            used_pct: z.number().finite().nullish(),
            remaining_pct: z.number().finite().nullish(),
            period_start: z.string().nullish(),
            resets_at: z.string().nullish(),
            duration_seconds: z.number().finite().nullish(),
          })
          .passthrough(),
      )
      .optional()
      .default([]),
    balances: z
      .array(
        z
          .object({
            id: z.string().min(1),
            label: z.string().min(1),
            used: z.number().finite().nullish(),
            remaining: z.number().finite().nullish(),
            limit: z.number().finite().nullish(),
            unit: z.string().min(1),
            resets_at: z.string().nullish(),
          })
          .passthrough(),
      )
      .optional()
      .default([]),
    can_chat: z.boolean().nullish(),
    chats_remaining: z.number().finite().nullish(),
  })
  .passthrough();

type MapleCliUsage = z.infer<typeof mapleCliUsageSchema>;
type EnvMap = Record<string, string | undefined>;
type StatKind = "file" | "dir" | null;

interface DiscoveredStore {
  kind: "store-v1" | "auth-json";
  storePath: string;
}

const knownAccountLabels = new Map<string, string>();
let cachedCommand: string | null = null;

export function resetMapleUsageCache(): void {
  knownAccountLabels.clear();
  cachedCommand = null;
}

function rememberAccountLabel(key: string, label: string): void {
  if (knownAccountLabels.has(key)) {
    knownAccountLabels.delete(key);
  } else if (knownAccountLabels.size >= MAX_KNOWN_LABELS) {
    const oldestKey = knownAccountLabels.keys().next().value;
    if (oldestKey !== undefined) {
      knownAccountLabels.delete(oldestKey);
    }
  }
  knownAccountLabels.set(key, label);
}

function nonEmpty(value: string | undefined): string | undefined {
  if (typeof value !== "string") return undefined;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

function candidateDataDirs(env: EnvMap): string[] {
  const home = nonEmpty(env.HOME) ?? nonEmpty(env.USERPROFILE);
  const xdgDataHome = nonEmpty(env.XDG_DATA_HOME);
  const localAppData = nonEmpty(env.LOCALAPPDATA);
  const appData = nonEmpty(env.APPDATA);

  const roots: string[] = [];
  const extraDirs: string[] = [];

  if (process.platform === "darwin") {
    if (home) {
      const appSupport = path.join(home, "Library", "Application Support");
      roots.push(appSupport);
      extraDirs.push(path.join(appSupport, "cloud.opensecret.maple.agent"));
    }
    if (xdgDataHome) roots.push(xdgDataHome);
    if (home) roots.push(path.join(home, ".local", "share"));
  } else if (process.platform === "win32") {
    for (const root of [
      localAppData,
      appData,
      home ? path.join(home, "AppData", "Local") : undefined,
      home ? path.join(home, "AppData", "Roaming") : undefined,
    ]) {
      if (root) roots.push(root);
    }
  } else {
    if (xdgDataHome) roots.push(xdgDataHome);
    if (home) roots.push(path.join(home, ".local", "share"));
  }

  const candidates: string[] = [];
  for (const root of roots) {
    for (const ns of DATA_NAMESPACES) {
      candidates.push(path.join(root, ns));
    }
  }
  candidates.push(...extraDirs);

  return [...new Set(candidates.map((candidate) => path.resolve(candidate)))];
}

function envFromLocatorInput(input: MapleUsageInput): EnvMap {
  return {
    HOME: input.home,
    USERPROFILE: input.home,
    XDG_DATA_HOME: input.xdgDataHome,
    XDG_CONFIG_HOME: input.xdgConfigHome,
    APPDATA: input.appData,
    LOCALAPPDATA: input.localAppData,
  };
}

function isAllowedStorePath(input: MapleUsageInput): boolean {
  if (!path.isAbsolute(input.storePath)) {
    return false;
  }
  const resolved = path.resolve(input.storePath);
  const allowedDirs = candidateDataDirs(envFromLocatorInput(input));
  return allowedDirs.some(
    (dir) =>
      resolved === path.join(dir, "store-v1") || resolved === path.join(dir, "auth.json"),
  );
}

async function statKind(targetPath: string): Promise<StatKind> {
  try {
    const info = await stat(targetPath);
    if (info.isDirectory()) return "dir";
    if (info.isFile()) return "file";
    return null;
  } catch {
    return null;
  }
}

async function isExecutableFile(targetPath: string): Promise<boolean> {
  if ((await statKind(targetPath)) !== "file") {
    return false;
  }
  if (process.platform === "win32") {
    return true;
  }
  try {
    await access(targetPath, constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

async function findMapleStore(env: EnvMap): Promise<DiscoveredStore | null> {
  for (const dataDir of candidateDataDirs(env)) {
    const storeV1 = path.join(dataDir, "store-v1");
    const authJson = path.join(dataDir, "auth.json");
    const [storeKind, authKind] = await Promise.all([statKind(storeV1), statKind(authJson)]);

    if (storeKind === "dir") {
      return { kind: "store-v1", storePath: storeV1 };
    }
    if (authKind === "file") {
      return { kind: "auth-json", storePath: authJson };
    }
  }
  return null;
}

async function readAuthUserId(authPath: string): Promise<string | undefined> {
  const info = await lstat(authPath);
  if (!info.isFile() || info.size > MAX_AUTH_FILE_BYTES) {
    return undefined;
  }
  const raw = await readFile(authPath, "utf8");
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return undefined;
  }
  if (!parsed || typeof parsed !== "object") return undefined;
  const userId = (parsed as { user_id?: unknown }).user_id;
  return typeof userId === "string" && userId.trim().length > 0 ? userId.trim() : undefined;
}

function accountKeyFor(storePath: string, userId: string | undefined): string {
  if (userId && ACCOUNT_KEY_PATTERN.test(userId)) {
    return userId;
  }
  if (userId) {
    return hashAccountKey(`maple:user:${userId}`);
  }
  return hashAccountKey(`maple:store:${storePath}`);
}

function buildLocatorInput(
  storePath: string,
  userId: string | undefined,
  env: EnvMap,
): MapleUsageInput {
  const input: MapleUsageInput = { storePath };
  if (userId) input.expectedAccountId = userId;
  const home = nonEmpty(env.HOME) ?? nonEmpty(env.USERPROFILE);
  const xdgDataHome = nonEmpty(env.XDG_DATA_HOME);
  const xdgConfigHome = nonEmpty(env.XDG_CONFIG_HOME);
  const appData = nonEmpty(env.APPDATA);
  const localAppData = nonEmpty(env.LOCALAPPDATA);
  if (home) input.home = home;
  if (xdgDataHome) input.xdgDataHome = xdgDataHome;
  if (xdgConfigHome) input.xdgConfigHome = xdgConfigHome;
  if (appData) input.appData = appData;
  if (localAppData) input.localAppData = localAppData;
  return input;
}

export async function discoverMapleAccounts(scope: UsageScope): Promise<UsageAccount[]> {
  if (scope.kind === "session" && scope.provider !== "maple") {
    return [];
  }

  const env: EnvMap = scope.kind === "session" ? scope.env : process.env;
  const store = await findMapleStore(env);
  if (!store) {
    return [];
  }

  let userId: string | undefined;
  if (store.kind === "auth-json") {
    try {
      userId = await readAuthUserId(store.storePath);
    } catch {
      userId = undefined;
    }
  }

  const key = accountKeyFor(store.storePath, userId);
  const label = knownAccountLabels.get(key);
  const input = buildLocatorInput(store.storePath, userId, env);

  return [
    {
      key,
      ...(label ? { label } : {}),
      harness: "Maple",
      provider: "maple",
      input,
    },
  ];
}

function setOrDeleteEnv(env: NodeJS.ProcessEnv, key: string, value: string | undefined): void {
  if (value) {
    env[key] = value;
  } else {
    delete env[key];
  }
}

function buildCommandEnv(input: MapleUsageInput): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {};

  for (const key of SUBPROCESS_ENV_ALLOWLIST) {
    const value = process.env[key];
    if (value !== undefined) {
      env[key] = value;
    }
  }
  for (const [key, value] of Object.entries(process.env)) {
    if (key.startsWith("MAPLE_") && key !== "MAPLE_AGENT_BIN" && value !== undefined) {
      env[key] = value;
    }
  }

  if (input.home) {
    env.HOME = input.home;
    if (process.platform === "win32") {
      env.USERPROFILE = input.home;
    }
  }
  setOrDeleteEnv(env, "XDG_DATA_HOME", input.xdgDataHome);
  setOrDeleteEnv(env, "XDG_CONFIG_HOME", input.xdgConfigHome);
  setOrDeleteEnv(env, "APPDATA", input.appData);
  setOrDeleteEnv(env, "LOCALAPPDATA", input.localAppData);
  return env;
}

function isEnoent(error: unknown): boolean {
  return (
    typeof error === "object" &&
    error !== null &&
    "code" in error &&
    (error as { code?: unknown }).code === "ENOENT"
  );
}

function isTimeoutError(error: unknown): boolean {
  if (typeof error !== "object" || error === null) return false;
  const err = error as { code?: unknown; killed?: unknown; signal?: unknown };
  return err.code === "ETIMEDOUT" || (err.killed === true && err.signal === "SIGTERM");
}

async function resolveFallbackCommand(): Promise<string | null> {
  // Always use the daemon's own home directory, never a session-supplied input.home.
  const home = nonEmpty(process.env.HOME) ?? nonEmpty(process.env.USERPROFILE);
  const binary = process.platform === "win32" ? "maple-agent.exe" : "maple-agent";
  const candidates: string[] = [];

  if (home) {
    candidates.push(path.join(home, ".cargo", "bin", binary));
    candidates.push(path.join(home, ".local", "bin", binary));
  }
  if (process.platform === "darwin") {
    candidates.push("/opt/homebrew/bin/maple-agent");
    candidates.push("/usr/local/bin/maple-agent");
    candidates.push("/Applications/Maple.app/Contents/MacOS/maple-agent");
    candidates.push("/Applications/Maple Work.app/Contents/MacOS/maple-agent");
    if (home) {
      candidates.push(path.join(home, "Applications", "Maple.app", "Contents", "MacOS", "maple-agent"));
      candidates.push(
        path.join(home, "Applications", "Maple Work.app", "Contents", "MacOS", "maple-agent"),
      );
    }
  }

  for (const candidate of candidates) {
    if (await isExecutableFile(candidate)) {
      return candidate;
    }
  }
  return null;
}

async function runMapleUsageCommand(input: MapleUsageInput): Promise<string> {
  const options = {
    env: buildCommandEnv(input),
    timeout: COMMAND_TIMEOUT_MS,
    maxBuffer: COMMAND_MAX_BUFFER_BYTES,
    ...(process.platform === "win32" ? {} : { shell: false as const }),
  };

  const explicitBin = nonEmpty(process.env.MAPLE_AGENT_BIN);
  if (explicitBin) {
    const { stdout } = await execCommand(explicitBin, ["usage", "--json"], options);
    return stdout;
  }

  const initial = cachedCommand ?? "maple-agent";
  try {
    const { stdout } = await execCommand(initial, ["usage", "--json"], options);
    cachedCommand = initial;
    return stdout;
  } catch (error) {
    if (!isEnoent(error)) {
      throw error;
    }
    cachedCommand = null;

    if (initial !== "maple-agent") {
      try {
        const { stdout } = await execCommand("maple-agent", ["usage", "--json"], options);
        cachedCommand = "maple-agent";
        return stdout;
      } catch (pathError) {
        if (!isEnoent(pathError)) {
          throw pathError;
        }
      }
    }

    const fallback = await resolveFallbackCommand();
    if (!fallback) {
      throw error;
    }
    const { stdout } = await execCommand(fallback, ["usage", "--json"], options);
    cachedCommand = fallback;
    return stdout;
  }
}

function extractCommandErrorText(error: unknown): string {
  if (typeof error === "object" && error !== null) {
    const stderr =
      "stderr" in error && typeof (error as { stderr?: unknown }).stderr === "string"
        ? (error as { stderr: string }).stderr.trim()
        : "";
    if (stderr) return stderr;
    const stdout =
      "stdout" in error && typeof (error as { stdout?: unknown }).stdout === "string"
        ? (error as { stdout: string }).stdout.trim()
        : "";
    if (stdout && !stdout.startsWith("{") && !stdout.startsWith("[")) {
      return stdout;
    }
  }
  if (error instanceof Error && error.message.trim()) {
    return error.message.trim();
  }
  return "Failed to run maple-agent usage";
}

function sanitizeErrorMessage(text: string): string {
  const first =
    text
      .replace(ANSI_ESCAPE_PATTERN, "")
      .split(/\r?\n/)
      .map((part) => part.replace(CONTROL_CHAR_PATTERN, " ").trim())
      .find((part) => part.length > 0) ?? "Failed to run maple-agent usage";

  let redacted = first;
  for (const pattern of SECRET_REDACTION_PATTERNS) {
    redacted = redacted.replace(pattern, "[redacted]");
  }
  if (redacted.length > MAX_ERROR_LENGTH) {
    return `${redacted.slice(0, MAX_ERROR_LENGTH - 3)}...`;
  }
  return redacted;
}

function classifyCommandFailure(error: unknown): UsageReport {
  if (isEnoent(error)) {
    return {
      status: "error",
      error: "maple-agent command was not found on PATH",
    };
  }

  if (isTimeoutError(error)) {
    return {
      status: "error",
      error: "maple-agent usage timed out",
    };
  }

  const rawText = extractCommandErrorText(error);
  const lower = rawText.toLowerCase();

  if (lower.includes("not signed in")) {
    return unavailable({
      kind: "no_quota",
      detail: "Not signed in. Run maple-agent login.",
    });
  }

  if (
    HTTP_401_PATTERN.test(rawText) ||
    lower.includes("unauthorized") ||
    lower.includes("session expired") ||
    lower.includes("token expired") ||
    lower.includes("sign in again")
  ) {
    return unavailable({
      kind: "rejected",
      status: 401,
      refreshedBy: "maple-agent",
    });
  }

  if (HTTP_403_PATTERN.test(rawText) || lower.includes("forbidden")) {
    return unavailable({
      kind: "rejected",
      status: 403,
      refreshedBy: "maple-agent",
    });
  }

  return {
    status: "error",
    error: sanitizeErrorMessage(rawText),
  };
}

function mapMapleUsageReport(data: MapleCliUsage): UsageReport {
  const windows: UsageWindow[] = data.windows.map((entry, index) => {
    const usedPct =
      typeof entry.used_pct === "number"
        ? Math.max(0, entry.used_pct)
        : typeof entry.remaining_pct === "number"
          ? Math.max(0, 100 - entry.remaining_pct)
          : null;
    const window = windowFromUsedPct({
      id: entry.id,
      label: entry.label,
      shortLabel: entry.short_label ?? undefined,
      summary: index === 0,
      utilizationPct: usedPct,
      durationSeconds:
        typeof entry.duration_seconds === "number" && entry.duration_seconds > 0
          ? entry.duration_seconds
          : undefined,
      resetsAt: entry.resets_at ?? null,
      tone: toneFromUsedPct(usedPct),
    });
    if (typeof entry.remaining_pct === "number") {
      window.remainingPct = Math.min(100, Math.max(0, entry.remaining_pct));
    }
    return window;
  });

  const balances: UsageBalance[] = [];
  for (const entry of data.balances) {
    const unitResult = mapleBalanceUnitSchema.safeParse(entry.unit);
    if (!unitResult.success) continue;
    const used = entry.used ?? null;
    const remaining = entry.remaining ?? null;
    const limit = entry.limit ?? null;
    const pct = usedPctOf(used, limit);
    balances.push({
      id: entry.id,
      label: entry.label,
      used,
      remaining,
      limit,
      unit: unitResult.data,
      resetsAt: entry.resets_at ?? null,
      tone: pct !== null ? toneFromUsedPct(pct) : balanceToneFromRemaining(remaining),
    });
  }

  const details: UsageDetail[] = [];
  if (typeof data.chats_remaining === "number") {
    details.push({
      id: "chats_remaining",
      label: "Chats remaining",
      value: String(data.chats_remaining),
      tone: balanceToneFromRemaining(data.chats_remaining),
    });
  }
  if (data.can_chat === false) {
    details.push({
      id: "chat_access",
      label: "Chat access",
      value: "Unavailable",
      tone: "danger",
    });
  }
  if (data.plan?.subscription_status && data.plan.subscription_status !== "active") {
    details.push({
      id: "subscription_status",
      label: "Subscription",
      value: data.plan.subscription_status,
      tone: "warning",
    });
  }

  if (windows.length === 0 && balances.length === 0 && data.plan?.is_subscribed === false) {
    return unavailable({
      kind: "no_quota",
      detail: "No active Maple plan",
    });
  }

  const planLabel = data.plan?.name ?? data.plan?.product_name ?? undefined;
  const observedAt = data.observed_at ?? undefined;

  return {
    status: "available",
    ...(planLabel ? { planLabel } : {}),
    ...(observedAt ? { observedAt } : {}),
    windows,
    ...(balances.length > 0 ? { balances } : {}),
    ...(details.length > 0 ? { details } : {}),
  };
}

export async function fetchMapleUsage(rawInput: unknown): Promise<UsageReport> {
  const input = mapleUsageInputSchema.parse(rawInput);

  if (!isAllowedStorePath(input)) {
    throw new Error("Invalid Maple data store path");
  }

  const storeKind = await statKind(input.storePath);
  if (!storeKind) {
    throw new Error("Maple data store disappeared");
  }

  let currentUserId: string | undefined;
  if (storeKind === "file") {
    currentUserId = await readAuthUserId(input.storePath);
    if (input.expectedAccountId && currentUserId && currentUserId !== input.expectedAccountId) {
      throw new Error("Maple login account changed");
    }
  }

  let stdout: string;
  try {
    stdout = await runMapleUsageCommand(input);
  } catch (error) {
    return classifyCommandFailure(error);
  }

  let rawJson: unknown;
  try {
    rawJson = JSON.parse(stdout);
  } catch {
    return {
      status: "error",
      error: "maple-agent usage returned invalid JSON",
    };
  }

  const parsed = mapleCliUsageSchema.safeParse(rawJson);
  if (!parsed.success) {
    return {
      status: "error",
      error: "maple-agent usage output did not match expected format",
    };
  }

  const data = parsed.data;
  const reportedAccountId = data.account?.id ?? undefined;
  if (input.expectedAccountId && reportedAccountId && reportedAccountId !== input.expectedAccountId) {
    throw new Error("Maple usage response returned a different account");
  }

  const key = accountKeyFor(input.storePath, input.expectedAccountId ?? currentUserId);
  if (data.account?.email) {
    rememberAccountLabel(key, data.account.email);
  }

  return mapMapleUsageReport(data);
}

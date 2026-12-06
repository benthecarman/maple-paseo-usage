import { access, readFile, stat } from "node:fs/promises";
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
const COMMAND_MAX_BUFFER_BYTES = 1024 * 1024;
const DATA_NAMESPACES = ["maple-agent", "maple-agent-prod", "maple-agent-dev"] as const;

export const mapleUsageInputSchema = z
  .object({
    storePath: z.string().min(1),
    authPath: z.string().min(1).optional(),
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

const knownAccountLabels = new Map<string, string>();

type EnvMap = Record<string, string | undefined>;

interface DiscoveredStore {
  storePath: string;
  authPath?: string;
}

function nonEmpty(value: string | undefined): string | undefined {
  if (typeof value !== "string") return undefined;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

function candidateDataDirs(env: EnvMap): string[] {
  const candidates: string[] = [];
  const home = nonEmpty(env.HOME) ?? nonEmpty(env.USERPROFILE);
  const xdgDataHome = nonEmpty(env.XDG_DATA_HOME);
  const localAppData = nonEmpty(env.LOCALAPPDATA);
  const appData = nonEmpty(env.APPDATA);

  if (process.platform === "darwin") {
    if (home) {
      const appSupport = path.join(home, "Library", "Application Support");
      for (const ns of DATA_NAMESPACES) {
        candidates.push(path.join(appSupport, ns));
      }
      candidates.push(path.join(appSupport, "cloud.opensecret.maple.agent"));
    }
    if (xdgDataHome) {
      for (const ns of DATA_NAMESPACES) {
        candidates.push(path.join(xdgDataHome, ns));
      }
    }
    if (home) {
      for (const ns of DATA_NAMESPACES) {
        candidates.push(path.join(home, ".local", "share", ns));
      }
    }
  } else if (process.platform === "win32") {
    for (const root of [
      localAppData,
      appData,
      home ? path.join(home, "AppData", "Local") : undefined,
      home ? path.join(home, "AppData", "Roaming") : undefined,
    ]) {
      if (!root) continue;
      for (const ns of DATA_NAMESPACES) {
        candidates.push(path.join(root, ns));
      }
    }
  } else {
    if (xdgDataHome) {
      for (const ns of DATA_NAMESPACES) {
        candidates.push(path.join(xdgDataHome, ns));
      }
    }
    if (home) {
      for (const ns of DATA_NAMESPACES) {
        candidates.push(path.join(home, ".local", "share", ns));
      }
    }
  }

  return [...new Set(candidates.map((candidate) => path.resolve(candidate)))];
}

async function isRegularFile(filePath: string): Promise<boolean> {
  try {
    const info = await stat(filePath);
    return info.isFile();
  } catch {
    return false;
  }
}

async function isDirectory(dirPath: string): Promise<boolean> {
  try {
    const info = await stat(dirPath);
    return info.isDirectory();
  } catch {
    return false;
  }
}

async function pathExists(targetPath: string): Promise<boolean> {
  try {
    await stat(targetPath);
    return true;
  } catch {
    return false;
  }
}

async function findMapleStore(env: EnvMap): Promise<DiscoveredStore | null> {
  for (const dataDir of candidateDataDirs(env)) {
    const storeV1 = path.join(dataDir, "store-v1");
    const authJson = path.join(dataDir, "auth.json");
    const hasStoreV1 = await isDirectory(storeV1);
    const hasAuthJson = await isRegularFile(authJson);

    if (hasStoreV1 || hasAuthJson) {
      return {
        storePath: hasStoreV1 ? storeV1 : authJson,
        ...(hasAuthJson ? { authPath: authJson } : {}),
      };
    }
  }
  return null;
}

async function readAuthUserId(authPath: string): Promise<string | undefined> {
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
  store: DiscoveredStore,
  userId: string | undefined,
  env: EnvMap,
): MapleUsageInput {
  const input: MapleUsageInput = { storePath: store.storePath };
  if (store.authPath) input.authPath = store.authPath;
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
  if (store.authPath) {
    try {
      userId = await readAuthUserId(store.authPath);
    } catch {
      userId = undefined;
    }
  }

  const key = accountKeyFor(store.storePath, userId);
  const label = knownAccountLabels.get(key);
  const input = buildLocatorInput(store, userId, env);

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

function buildCommandEnv(input: MapleUsageInput): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = { ...process.env };
  if (input.home) {
    env.HOME = input.home;
    if (process.platform === "win32") {
      env.USERPROFILE = input.home;
    }
  }
  if (input.xdgDataHome) {
    env.XDG_DATA_HOME = input.xdgDataHome;
  }
  if (input.xdgConfigHome) {
    env.XDG_CONFIG_HOME = input.xdgConfigHome;
  }
  if (input.appData) {
    env.APPDATA = input.appData;
  }
  if (input.localAppData) {
    env.LOCALAPPDATA = input.localAppData;
  }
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

async function resolveFallbackCommand(input: MapleUsageInput): Promise<string | null> {
  const home = input.home ?? nonEmpty(process.env.HOME) ?? nonEmpty(process.env.USERPROFILE);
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
    try {
      await access(candidate);
      return candidate;
    } catch {
      // Try next candidate.
    }
  }
  return null;
}

async function runMapleUsageCommand(input: MapleUsageInput): Promise<string> {
  const env = buildCommandEnv(input);
  const options = {
    env,
    timeout: COMMAND_TIMEOUT_MS,
    maxBuffer: COMMAND_MAX_BUFFER_BYTES,
  };
  const explicitBin = nonEmpty(process.env.MAPLE_AGENT_BIN);
  if (explicitBin) {
    const { stdout } = await execCommand(explicitBin, ["usage", "--json"], options);
    return stdout;
  }

  try {
    const { stdout } = await execCommand("maple-agent", ["usage", "--json"], options);
    return stdout;
  } catch (error) {
    if (!isEnoent(error)) {
      throw error;
    }
    const fallback = await resolveFallbackCommand(input);
    if (!fallback) {
      throw error;
    }
    const { stdout } = await execCommand(fallback, ["usage", "--json"], options);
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
    if (stdout) return stdout;
  }
  if (error instanceof Error && error.message.trim()) {
    return error.message.trim();
  }
  return "Failed to run maple-agent usage";
}

function firstLine(text: string): string {
  const line = text
    .split(/\r?\n/)
    .map((part) => part.trim())
    .find((part) => part.length > 0);
  return line ?? text;
}

function classifyCommandFailure(error: unknown): UsageReport {
  if (isEnoent(error)) {
    return {
      status: "error",
      error: "maple-agent command was not found on PATH",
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
    lower.includes("401") ||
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

  if (lower.includes("403") || lower.includes("forbidden")) {
    return unavailable({
      kind: "rejected",
      status: 403,
      refreshedBy: "maple-agent",
    });
  }

  return {
    status: "error",
    error: firstLine(rawText),
  };
}

export async function fetchMapleUsage(rawInput: unknown): Promise<UsageReport> {
  const input = mapleUsageInputSchema.parse(rawInput);

  if (!(await pathExists(input.storePath))) {
    throw new Error("Maple data store disappeared");
  }

  let currentUserId: string | undefined;
  if (input.authPath && (await isRegularFile(input.authPath))) {
    currentUserId = await readAuthUserId(input.authPath);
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
    knownAccountLabels.set(key, data.account.email);
  }

  const windows: UsageWindow[] = data.windows.map((entry, index) => {
    const usedPct =
      typeof entry.used_pct === "number"
        ? entry.used_pct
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
      window.remainingPct = entry.remaining_pct;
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

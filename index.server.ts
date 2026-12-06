import type { PluginServerContext } from "@getpaseo/plugin/server";
import {
  discoverMapleAccounts,
  fetchMapleUsage,
  mapleUsageInputSchema,
  resetMapleUsageCache,
} from "./server/maple-usage";

export default function contribute(server: PluginServerContext) {
  server.registerUsageSource({
    id: "maple",
    label: "Maple",
    icon: "icon.svg",
    providers: ["maple"],
    input: mapleUsageInputSchema,
    discover: discoverMapleAccounts,
    fetch: fetchMapleUsage,
  });
  return () => {
    resetMapleUsageCache();
  };
}

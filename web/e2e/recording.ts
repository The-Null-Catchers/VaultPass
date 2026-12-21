import { test } from "@playwright/test";

/** Options for an extra browser context: recorded too when E2E_RECORD=1 (local only). */
export function contextOptions(name: string) {
  if (process.env.E2E_RECORD !== "1") return {};
  return { recordVideo: { dir: test.info().outputPath(name), size: { width: 1280, height: 890 } } };
}

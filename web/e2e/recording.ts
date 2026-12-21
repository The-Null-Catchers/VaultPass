import { test, type Page } from "@playwright/test";

/** Options for an extra browser context: recorded too when E2E_RECORD=1 (local only). */
export function contextOptions(name: string) {
  if (process.env.E2E_RECORD !== "1") return {};
  return { recordVideo: { dir: test.info().outputPath(name), size: { width: 1280, height: 890 } } };
}

/** Saves a named full-page screenshot when E2E_SCREENSHOTS names a directory (local only). */
export async function evidence(page: Page, name: string) {
  const dir = process.env.E2E_SCREENSHOTS;
  if (!dir) return;
  await page.screenshot({ path: `${dir}/${name}.png`, fullPage: false });
}

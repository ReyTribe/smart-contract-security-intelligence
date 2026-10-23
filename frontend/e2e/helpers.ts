import { expect, type Page, type APIRequestContext } from "@playwright/test";

export const API = "http://localhost:8000";

/** Collect console errors, uncaught exceptions and failed requests while a page is used. */
export function watch(page: Page, allowStatus: (url: string, status: number) => boolean = () => false) {
  const problems: string[] = [];
  page.on("console", (msg) => {
    if (msg.type() === "error" && !/Failed to load resource/.test(msg.text())) problems.push(`console: ${msg.text()}`);
  });
  page.on("pageerror", (err) => problems.push(`exception: ${err.message}`));
  page.on("response", (res) => {
    const url = res.url();
    if (res.status() >= 400 && /localhost:(3000|8000)/.test(url) && !allowStatus(url, res.status())) {
      problems.push(`HTTP ${res.status()} ${url}`);
    }
  });
  return { problems, assertClean: () => expect(problems, problems.join("\n")).toEqual([]) };
}

/** Wait until the page has rendered its heading and loading skeletons are gone. */
export async function settled(page: Page) {
  await expect(page.locator("main h1, h1").first()).toBeVisible();
  await expect(page.locator('[aria-busy="true"]')).toHaveCount(0);
  await page.waitForTimeout(800); // live data (SSE, polling) settles
}

export async function getJson<T>(request: APIRequestContext, path: string): Promise<T> {
  const res = await request.get(`${API}${path}`);
  expect(res.ok(), `${path} -> ${res.status()}`).toBeTruthy();
  return (await res.json()) as T;
}

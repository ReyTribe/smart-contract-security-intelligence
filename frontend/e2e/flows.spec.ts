import { expect, test } from "@playwright/test";
import { API, getJson, settled, watch } from "./helpers";

type Run = { id: string; tiers: Record<string, number> };
type Finding = { run_id: string; id: string; tier: string; locations: string[] };

test("command palette finds a page and navigates to it", async ({ page }) => {
  const w = watch(page);
  await page.goto("/app");
  await settled(page);
  await page.keyboard.press(process.platform === "darwin" ? "Meta+K" : "Control+K");
  const input = page.getByRole("combobox");
  await expect(input).toBeFocused();
  await input.fill("settings");
  await expect(page.getByRole("option", { name: /Settings/ }).first()).toBeVisible();
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/\/settings$/);
  await expect(page.getByRole("heading", { name: "Settings", level: 1 })).toBeVisible();
  w.assertClean();
});

test("new audit validates the address before anything is fetched", async ({ page }) => {
  const w = watch(page);
  await page.goto("/audit/new");
  await settled(page);
  const fetch = page.getByRole("button", { name: "Fetch and map" });
  await expect(fetch).toBeDisabled();
  await page.getByLabel("Contract address").fill("0x1234");
  await expect(page.getByText("An address is 0x followed by 40 hex characters.")).toBeVisible();
  await expect(fetch).toBeDisabled();
  await page.getByLabel("Contract address").fill("0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2");
  await expect(fetch).toBeEnabled();
  await page.getByRole("radio", { name: /Zip file/ }).click();
  await expect(page.getByText("Drop a .zip here, or click to choose")).toBeVisible();
  await expect(fetch).toBeDisabled(); // no file chosen yet
  w.assertClean();
});

test("run workspace tabs switch and show their content", async ({ page, request }) => {
  const runs = await getJson<Run[]>(request, "/api/runs");
  const run = runs.find((r) => Object.keys(r.tiers).length > 0);
  test.skip(!run, "no audit run with findings on this machine");
  const w = watch(page);
  await page.goto(`/audits/${encodeURIComponent(run!.id)}`);
  await settled(page);
  for (const [tab, expected] of [
    ["Invariants", /Invariants|No invariant ledger yet/],
    ["Coverage", /entry points examined|No coverage ledger yet/],
    ["Cost", /Tokens|No cost recorded/],
    ["Report", /Security review|No report yet/],
    ["Findings", /Finding|No findings yet/],
  ] as const) {
    await page.getByRole("tab", { name: new RegExp(`^${tab}`) }).click();
    await expect(page.getByRole("tabpanel")).toContainText(expected);
  }
  w.assertClean();
});

test("a finding shows its cited code next to the claim", async ({ page, request }) => {
  const findings = await getJson<Finding[]>(request, "/api/findings");
  const finding = findings.find((f) => f.tier === "confirmed" && f.locations.length > 0);
  test.skip(!finding, "no confirmed finding on this machine");
  const w = watch(page, (url, status) => status === 404 && url.includes("/source?"));
  await page.goto(`/findings/${encodeURIComponent(finding!.run_id)}/${encodeURIComponent(finding!.id)}`);
  await settled(page);
  const evidence = page.getByRole("region", { name: "Cited code" });
  await expect(evidence).toBeVisible();
  await expect(evidence.getByRole("tab").first()).toHaveAttribute("aria-selected", "true");
  // Either the highlighted source lines or an explicit "not available" state, never a blank panel.
  await expect(evidence.locator("tr.bg-accent-soft").first().or(evidence.getByText(/Source file not available/))).toBeVisible();
  w.assertClean();
});

test("settings save to the backend and are restored", async ({ page, request }) => {
  const before = (await getJson<{ settings: Record<string, unknown> }>(request, "/api/settings")).settings;
  const target = before.default_chain === "base" ? "arbitrum" : "base";
  const w = watch(page);
  try {
    await page.goto("/settings");
    await settled(page);
    await page.getByLabel("Default chain").selectOption(target);
    await expect(page.getByText("Unsaved changes")).toBeVisible();
    await page.getByRole("button", { name: "Save" }).click();
    await expect(page.getByRole("status").filter({ hasText: "Saved" })).toBeVisible();
    const after = (await getJson<{ settings: Record<string, unknown> }>(request, "/api/settings")).settings;
    expect(after.default_chain).toBe(target);
    await page.goto("/audit/new");
    await expect(page.getByLabel("Chain", { exact: true })).toHaveValue(target);
    w.assertClean();
  } finally {
    await request.put(`${API}/api/settings`, { data: before });
  }
});

test("a program can be created, opened and deleted", async ({ page, request }) => {
  const name = `Smoke test program ${Date.now()}`;
  const w = watch(page);
  let created: string | undefined;
  try {
    await page.goto("/programs");
    await settled(page);
    await page.getByRole("button", { name: "New program" }).click();
    await page.getByLabel("Name", { exact: true }).fill(name);
    await page.getByLabel("Asset", { exact: true }).fill("0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2");
    await page.getByLabel("Authorization").fill("automated smoke test");
    const create = page.getByRole("button", { name: "Create program" });
    await expect(create).toBeDisabled(); // authorization not confirmed yet
    await page.getByRole("checkbox", { name: /I am authorized/ }).check();
    await create.click();
    await expect(page).toHaveURL(/\/programs\/prg-[0-9a-f]{10}$/);
    created = page.url().split("/").pop();
    await expect(page.getByRole("heading", { name, level: 1 })).toBeVisible();
    await expect(page.getByRole("link", { name: "Audit", exact: true })).toHaveAttribute("href", /source=chain&value=0xC02a/);
    await page.getByRole("button", { name: "Delete", exact: true }).click();
    await page.getByRole("button", { name: "Delete program and its submissions" }).click();
    await expect(page).toHaveURL(/\/programs$/);
    expect((await request.get(`${API}/api/programs/${created}`)).status()).toBe(404);
    created = undefined;
    w.assertClean();
  } finally {
    if (created) await request.delete(`${API}/api/programs/${created}`);
  }
});

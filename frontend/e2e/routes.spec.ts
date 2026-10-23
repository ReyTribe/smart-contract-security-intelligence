import { expect, test } from "@playwright/test";
import { getJson, settled, watch } from "./helpers";

type Run = { id: string; tiers: Record<string, number> };
type Finding = { run_id: string; id: string; tier: string };

const STATIC = ["/", "/how-it-works", "/app", "/audits", "/audit/new", "/findings", "/reports", "/programs", "/monitor",
  "/knowledge", "/evaluations", "/system", "/settings"];

test("every page renders without errors", async ({ page, request }, info) => {
  const runs = await getJson<Run[]>(request, "/api/runs");
  const findings = await getJson<Finding[]>(request, "/api/findings");
  const families = await getJson<{ id: string; has_cards: boolean }[]>(request, "/api/kb/families");
  const evaluations = await getJson<{ slug: string }[]>(request, "/api/evaluations");
  const run = runs.find((r) => Object.keys(r.tiers).length > 0) ?? runs[0];
  const finding = findings.find((f) => f.tier !== "rejected");
  const dynamic = [
    run && `/audits/${encodeURIComponent(run.id)}`,
    run && `/audits/${encodeURIComponent(run.id)}?tab=invariants`,
    run && `/audits/${encodeURIComponent(run.id)}?tab=report`,
    finding && `/findings/${encodeURIComponent(finding.run_id)}/${encodeURIComponent(finding.id)}`,
    families.find((f) => f.has_cards) && `/knowledge/${families.find((f) => f.has_cards)!.id}`,
    evaluations[0] && `/evaluations/${encodeURIComponent(evaluations[0].slug)}`,
  ].filter(Boolean) as string[];

  for (const path of [...STATIC, ...dynamic]) {
    await test.step(path, async () => {
      // A finding's cited file can legitimately be missing from the clone (the evidence panel says so).
      const w = watch(page, (url, status) => status === 404 && url.includes("/source?"));
      await page.goto(path);
      await settled(page);
      await expect(page.locator("h1")).toHaveCount(1);
      if (info.project.name === "mobile") {
        const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
        expect(overflow, `${path} scrolls sideways by ${overflow}px`).toBeLessThanOrEqual(1);
      }
      const unnamed = await page.locator("button:visible").evaluateAll((buttons) =>
        buttons.filter((b) => !(b.textContent?.trim() || b.getAttribute("aria-label") || b.getAttribute("title"))).length);
      expect(unnamed, `${path} has buttons without an accessible name`).toBe(0);
      w.assertClean();
    });
  }
});

test("unknown pages show a not-found state, not a crash", async ({ page }) => {
  const w = watch(page, (_url, status) => status === 404);
  await page.goto("/programs/prg-0000000000");
  await expect(page.getByRole("heading", { name: "Program not found" })).toBeVisible();
  await page.goto("/audits/does-not-exist");
  await expect(page.getByText("Run not found")).toBeVisible();
  w.assertClean();
});

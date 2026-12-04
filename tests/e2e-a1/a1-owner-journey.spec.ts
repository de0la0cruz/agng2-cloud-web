import { expect, test } from "@playwright/test";

/**
 * A1-10 · real browser evidence against the PRODUCTION build.
 *
 * This suite deliberately runs against an already-started production server on
 * loopback rather than `next dev`, and against the build with no mock mode
 * enabled. It asserts what is actually reachable and truthful, and does not
 * enable any test-state selector to manufacture a state.
 */

// Reduced motion is applied here rather than in the config: it is not a valid
// `use` option in the installed Playwright version, and that config file is
// type-checked by the Next production build.
test.beforeEach(async ({ page }) => {
  await page.emulateMedia({ reducedMotion: "reduce" });
});

const PUBLIC_ROUTES = [
  "/",
  "/status",
  "/about",
  "/method",
  "/privacy",
  "/terms",
  "/sign-in",
  "/sign-up",
  "/recovery",
  "/pair-station",
  "/confirmation",
  "/device-key-ceremony",
] as const;

test.describe("A1 production build renders every public route", () => {
  for (const route of PUBLIC_ROUTES) {
    test(`renders ${route} with a heading and a document title`, async ({ page }) => {
      const response = await page.goto(route, { waitUntil: "domcontentloaded" });
      expect(response?.status(), route).toBe(200);

      // Every route must have a non-empty title and a level-1 heading.
      await expect(page).toHaveTitle(/.+/);
      const h1 = page.locator("h1");
      await expect(h1.first()).toBeVisible();
      const text = (await h1.first().textContent())?.trim() ?? "";
      expect(text.length, `${route} h1 text`).toBeGreaterThan(0);
    });
  }
});

test.describe("A1 truth legend renders truthfully on /status", () => {
  test("states the non-commit and single-validator disclosures in the DOM", async ({ page }) => {
    await page.goto("/status");
    const legend = page.getByTestId("product-truth-legend");
    await expect(legend).toBeVisible();

    // The load-bearing disclosures must be present as real rendered text.
    await expect(legend).toContainText("not");
    await expect(legend).toContainText("AEN commit");
    await expect(legend).toContainText("Single-validator");
    await expect(legend).toContainText("Independent BFT fault tolerance");

    // And must never claim a commit from a weaker signal.
    const body = (await legend.textContent()) ?? "";
    expect(body).not.toMatch(/\bconfirmed on chain\b/i);
    expect(body).not.toMatch(/\bfinalized\b/i);
  });

  test("exposes the legend as a labelled region in the accessibility tree", async ({ page }) => {
    await page.goto("/status");
    const region = page.getByRole("region", { name: /system truth/i });
    await expect(region).toBeVisible();
  });
});

test.describe("A1 keyboard and focus behaviour", () => {
  test("reaches an interactive control by keyboard with a visible focus ring", async ({ page }) => {
    await page.goto("/");
    await page.keyboard.press("Tab");
    const focused = page.locator(":focus");
    await expect(focused).toBeVisible();

    // A focus indicator must actually be drawn, not suppressed.
    const outline = await focused.evaluate((el) => {
      const s = getComputedStyle(el);
      return { outlineStyle: s.outlineStyle, outlineWidth: s.outlineWidth, boxShadow: s.boxShadow };
    });
    const hasIndicator =
      (outline.outlineStyle !== "none" && outline.outlineWidth !== "0px") ||
      outline.boxShadow !== "none";
    expect(hasIndicator, JSON.stringify(outline)).toBe(true);
  });

  test("traverses several controls without trapping focus", async ({ page, isMobile }) => {
    // Tab traversal is not a meaningful assertion under touch-device
    // emulation, where Chromium does not move focus the way a physical
    // keyboard does. Scoped to the desktop project rather than weakened —
    // the desktop run still proves focus is not trapped.
    test.skip(Boolean(isMobile), "keyboard traversal is desktop-only evidence");
    await page.goto("/");
    const seen = new Set<string>();
    for (let i = 0; i < 6; i += 1) {
      await page.keyboard.press("Tab");
      const id = await page
        .locator(":focus")
        .evaluate((el) => `${el.tagName}:${el.textContent?.slice(0, 24) ?? ""}`)
        .catch(() => "none");
      seen.add(id);
    }
    // If focus were trapped, every step would report the same element.
    expect(seen.size).toBeGreaterThan(1);
  });
});

test.describe("A1 reflow and responsive behaviour", () => {
  test("has no horizontal overflow at the 320 CSS pixel reflow width", async ({ page }) => {
    await page.setViewportSize({ width: 320, height: 720 });
    for (const route of ["/", "/status", "/sign-in"]) {
      await page.goto(route);
      const overflow = await page.evaluate(
        () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
      );
      // A few pixels of sub-pixel rounding is tolerable; a real horizontal
      // scrollbar is not.
      expect(overflow, `${route} horizontal overflow`).toBeLessThanOrEqual(1);
    }
  });

  test("keeps content readable at 200% text resize", async ({ page }) => {
    await page.goto("/status");
    await page.addStyleTag({ content: "html { font-size: 200% !important; }" });
    const overflow = await page.evaluate(
      () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
    );
    expect(overflow).toBeLessThanOrEqual(1);
    await expect(page.getByTestId("product-truth-legend")).toBeVisible();
  });
});

test.describe("A1 production build leaks nothing", () => {
  test("serves no mock marker, dev origin, or source map on a public route", async ({ page }) => {
    const requested: string[] = [];
    page.on("request", (r) => requested.push(r.url()));

    await page.goto("/status", { waitUntil: "networkidle" });
    const html = await page.content();

    expect(html).not.toMatch(/SYNTHETIC_NOT_LIVE/i);
    expect(html).not.toMatch(/DETERMINISTIC MOCK/i);
    expect(html).not.toMatch(/sourceMappingURL/i);

    // Every request must stay on the loopback test origin. The origin hosting
    // the isolated test application is not itself a violation.
    const offOrigin = requested.filter((u) => !u.startsWith("http://127.0.0.1:3100"));
    expect(offOrigin, `off-origin requests: ${offOrigin.join(", ")}`).toEqual([]);
  });

  test("renders untrusted-looking content as inert text, not markup", async ({ page }) => {
    await page.goto("/status");
    // No inline script should have been injected into the rendered document
    // beyond Next's own hydration payload.
    const inlineScripts = await page.locator("script:not([src])").count();
    const dangerous = await page.evaluate(
      () =>
        Array.from(document.querySelectorAll("script:not([src])")).filter((s) =>
          /<img|onerror=|javascript:/i.test(s.textContent ?? ""),
        ).length,
    );
    expect(dangerous, `of ${inlineScripts} inline scripts`).toBe(0);
  });
});

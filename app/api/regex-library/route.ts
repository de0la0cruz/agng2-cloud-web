// Relative rather than the "@/" alias used by product/v1 routes: this route is
// unit-tested by importing it directly, and vitest resolves no "@/" alias.
import { projectRegexLibraryBinding } from "../../../lib/server/regex-library-binding";

/**
 * Live read-only surface for the AG:NG REGEX Library / Suite / Registry binding.
 *
 * Read-only by construction: GET only, no mutation, no request body, no provider
 * or ledger reach. It reports registry identity and which foundation is the live
 * pin — never corpus bytes, never an absolute host path, never a truth verdict.
 *
 * This is not a product/v1 operation and asserts nothing about PRODUCT_ROUTE_ACTIVE.
 */
export const dynamic = "force-dynamic";

export function GET(): Response {
  try {
    return Response.json(projectRegexLibraryBinding(), {
      status: 200,
      headers: { "Cache-Control": "no-store" },
    });
  } catch {
    // Fail closed: a drifted or unreadable pin must not degrade into a served answer.
    return Response.json(
      {
        type: "https://agng.local/problems/regex_library_unavailable",
        title: "REGEX library binding unavailable",
        status: 503,
        detail: "The REGEX Library / Suite / Registry failed its integrity check on load.",
        code: "regex_library_unavailable",
      },
      { status: 503, headers: { "Cache-Control": "no-store" } },
    );
  }
}

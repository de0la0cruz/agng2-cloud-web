import { handleProductOperation, OPERATIONS } from "@agng/product-application-contract";

/** Map request path suffix under /api/product/v1/* to operationId. */
const PATH_TO_OP: Record<string, string> = Object.fromEntries(
  OPERATIONS.filter((o) => o.route.startsWith("/api/product/v1/")).map((o) => {
    const suffix = o.route.replace("/api/product/v1/", "");
    return [suffix, o.operationId];
  }),
);

export function dispatchProductV1(
  pathSuffix: string,
  method: string,
  body?: Record<string, unknown>,
): Response {
  const operationId = PATH_TO_OP[pathSuffix];
  if (!operationId) {
    return Response.json(
      {
        type: "https://agng.local/problems/not_found",
        title: "Not Found",
        status: 404,
        detail: `No product contract for ${pathSuffix}`,
        code: "not_found",
      },
      { status: 404, headers: { "Cache-Control": "no-store" } },
    );
  }
  const result = handleProductOperation(
    operationId,
    body === undefined ? { method } : { method, body },
  );
  const headers = { "Cache-Control": "no-store" };
  if (!result.ok) {
    return Response.json(result.problem, { status: result.status, headers });
  }
  return Response.json(result.body, { status: result.status, headers });
}

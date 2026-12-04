import { dispatchProductV1 } from "@/lib/product-application-dispatch";

const PATH_SUFFIX = "product1/pairing/status";

export async function GET() {
  return dispatchProductV1(PATH_SUFFIX, "GET");
}

export async function POST(request: Request) {
  let body: Record<string, unknown> | undefined;
  try {
    body = (await request.json()) as Record<string, unknown>;
  } catch {
    body = {};
  }
  return dispatchProductV1(PATH_SUFFIX, "POST", body);
}

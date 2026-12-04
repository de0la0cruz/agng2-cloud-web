import { readFileSync } from "node:fs";
import { join } from "node:path";

import { describe, expect, it } from "vitest";

const appRoot = join(import.meta.dirname, "..");
const archiveSource = readFileSync(join(appRoot, "app/workspace/archive/page.tsx"), "utf8");
const detailSource = readFileSync(
  join(appRoot, "app/workspace/archive/[artifactId]/page.tsx"),
  "utf8",
);
const workspaceLayoutSource = readFileSync(join(appRoot, "app/workspace/layout.tsx"), "utf8");

describe("authenticated archive detail UI", () => {
  it("links each archive projection to its stable detail route under the member shell", () => {
    expect(archiveSource).toContain("/workspace/archive/${artifact.artifactId}");
    expect(workspaceLayoutSource).toContain("<MemberShell>{children}</MemberShell>");
    expect(detailSource).toContain("useMemberGatewaySession");
    expect(detailSource).toContain('href="/workspace/archive"');
  });

  it("loads and verifies bounded text while rendering citation and provenance fields as text", () => {
    expect(detailSource).toContain("getMemberArtifactDetail");
    expect(detailSource).toContain("getMemberArtifactText");
    expect(detailSource).toContain("projection.citations.map");
    expect(detailSource).toContain("processingProfileChecksum");
    expect(detailSource).toContain("sourceReleaseChecksum");
    expect(detailSource).toContain("<pre");
    expect(detailSource).not.toContain("dangerouslySetInnerHTML");
  });

  it("offers only the supported row-version-bound pin, unpin, and exact deletion actions", () => {
    expect(detailSource).toContain('"pin_artifact"');
    expect(detailSource).toContain('"unpin_artifact"');
    expect(detailSource).toContain('"request_artifact_deletion"');
    expect(detailSource).toContain("expectedRowVersion: current.rowVersion");
    expect(detailSource).toContain("window.confirm");
  });
});

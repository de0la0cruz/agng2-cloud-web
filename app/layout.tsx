import type { Metadata } from "next";
import type { ReactNode } from "react";

import { IdentityCallbackForwarder } from "../components/identity-callback-forwarder";
import { MockBanner } from "../components/mock-banner";
import "./globals.css";

export const metadata: Metadata = {
  title: {
    default: "AG:NG Member Portal",
    template: "%s · AG:NG Member Portal",
  },
  description:
    "A reduced member interface for source-bounded requests processed by an owner-operated station.",
  robots: { index: false, follow: false },
};

export default function RootLayout({ children }: Readonly<{ children: ReactNode }>) {
  return (
    <html lang="en">
      <body>
        <MockBanner />
        <IdentityCallbackForwarder>{children}</IdentityCallbackForwarder>
      </body>
    </html>
  );
}

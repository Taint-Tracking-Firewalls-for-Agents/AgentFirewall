import type { Metadata } from "next";
import "./globals.css";
import { SiteShell } from "@/components/SiteShell";

export const metadata: Metadata = {
  title: "AgentFirewall — Know what influenced your AI. Control what it can do.",
  description:
    "Deterministic data-provenance security layer and MCP reverse proxy for AI agents. Local-first ALLOW, ASK, and BLOCK enforcement.",
  verification: {
    google: "Yvgaa8CT06VtPEwc56-yeJGoqs36WPGSOo8OGWdYA90",
  },
  icons: {
    icon: [
      { url: "/favicon.ico", sizes: "any" },
      { url: "/brand/logo-32.png", type: "image/png", sizes: "32x32" },
      { url: "/brand/logo-64.png", type: "image/png", sizes: "64x64" },
    ],
  },
};

const THEME_INIT_SCRIPT = `try{var t=localStorage.getItem("afw_site_theme");document.documentElement.setAttribute("data-theme",t==="light"?"light":"dark");}catch(e){document.documentElement.setAttribute("data-theme","dark");}`;

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" data-theme="dark" suppressHydrationWarning>
      <head>
        <script dangerouslySetInnerHTML={{ __html: THEME_INIT_SCRIPT }} />
      </head>
      <body>
        <SiteShell>{children}</SiteShell>
      </body>
    </html>
  );
}

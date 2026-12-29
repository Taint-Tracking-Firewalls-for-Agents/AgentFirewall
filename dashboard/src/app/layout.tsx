import type { Metadata } from "next";
import "./globals.css";
import { CommandCenterProvider } from "@/components/CommandCenterProvider";
import { AppShell } from "@/components/AppShell";

export const metadata: Metadata = {
  title: "AgentFirewall — Command Center",
  description: "Know what influenced your AI. Control what it can do.",
  icons: {
    icon: [
      { url: "/favicon.ico", sizes: "any" },
      { url: "/brand/logo-32.png", type: "image/png", sizes: "32x32" },
      { url: "/brand/logo-64.png", type: "image/png", sizes: "64x64" },
    ],
  },
};

const THEME_INIT_SCRIPT = `try{var t=localStorage.getItem("afw_theme");document.documentElement.setAttribute("data-theme",t==="light"?"light":"dark");}catch(e){document.documentElement.setAttribute("data-theme","dark");}`;

export default function RootLayout({
  children,
}: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="en" data-theme="dark" suppressHydrationWarning>
      <head>
        <script dangerouslySetInnerHTML={{ __html: THEME_INIT_SCRIPT }} />
      </head>
      <body>
        <a
          href="#main-content"
          className="sr-only focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-50 focus:px-3 focus:py-1.5 focus:text-xs focus:font-semibold focus:rounded focus:bg-white focus:text-slate-900 focus:border focus:border-slate-900"
        >
          Skip to main content
        </a>
        <CommandCenterProvider>
          <AppShell>{children}</AppShell>
        </CommandCenterProvider>
      </body>
    </html>
  );
}

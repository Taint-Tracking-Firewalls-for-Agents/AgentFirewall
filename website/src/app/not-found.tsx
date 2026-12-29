import Link from "next/link";

export default function NotFound() {
  return (
    <div className="max-w-lg mx-auto py-16 text-center space-y-4">
      <div className="text-sm font-mono uppercase tracking-widest" style={{ color: "var(--muted)" }}>
        404 — Not Found
      </div>
      <h1 className="font-display font-extrabold text-3xl">Page not found</h1>
      <p className="text-[13px]" style={{ color: "var(--muted)" }}>
        The page you requested does not exist on the public AgentFirewall site.
      </p>
      <div className="flex justify-center gap-3 pt-2">
        <Link
          href="/"
          className="px-4 py-2 rounded-lg text-[12px] font-semibold border"
          style={{
            backgroundColor: "var(--cta-bg)",
            color: "var(--cta-ink)",
            borderColor: "var(--cta-border)",
          }}
        >
          Back to Overview
        </Link>
        <Link
          href="/docs"
          className="px-4 py-2 rounded-lg text-[12px] font-semibold border"
          style={{ borderColor: "var(--line-strong)", backgroundColor: "var(--panel)" }}
        >
          Open Docs
        </Link>
      </div>
    </div>
  );
}

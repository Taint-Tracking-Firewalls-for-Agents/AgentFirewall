export default function SecurityPage() {
  return (
    <div className="space-y-6 max-w-4xl">
      <h1 className="font-display font-black text-4xl lg:text-5xl uppercase">
        Security &amp; Privacy Boundary
      </h1>
      <section className="afw-card p-5 space-y-2 text-[12px]">
        <h2 className="font-display font-bold text-2xl uppercase">Public vs. Local Separation</h2>
        <p style={{ color: "var(--muted)" }}>
          This public website, documentation, and synthetic demo contain zero credentials, zero private audit logs, and zero connections to any local AgentFirewall engine.
        </p>
        <p style={{ color: "var(--muted)" }}>
          Your real Python Security Engine, enforcement policies, operator credentials, and HMAC-SHA256 audit history remain strictly local on your machine or inside your own isolated Linux/Docker deployment.
        </p>
      </section>
      <section className="afw-card p-5 space-y-2 text-[12px]">
        <h2 className="font-display font-bold text-2xl uppercase">Reporting Vulnerabilities</h2>
        <p style={{ color: "var(--muted)" }}>
          Please report security issues privately through GitHub Security Advisories on{" "}
          <a
            className="underline"
            style={{ color: "var(--sec-trust)" }}
            href="https://github.com/Taint-Tracking-Firewalls-for-Agents/AgentFirewall/security"
            target="_blank"
            rel="noreferrer"
          >
            Taint-Tracking-Firewalls-for-Agents/AgentFirewall
          </a>
          . Never post real tokens or private email contents in public issues.
        </p>
      </section>
    </div>
  );
}

import type { ReactNode } from "react"

export type Severity = "critical" | "high" | "unknown"

const SEVERITY_LABEL: Record<Severity, string> = {
  critical: "Critical",
  high: "High",
  unknown: "Unknown",
}

export function Sev({ level }: { level: Severity }) {
  return <span className={`lp-sev lp-sev--${level}`}>{SEVERITY_LABEL[level]}</span>
}

/** A panel built from the product's own rows. Decorative: the section's text carries the meaning. */
export function Panel({
  label,
  className = "",
  children,
}: {
  label: string
  className?: string
  children: ReactNode
}) {
  return (
    <figure className={`lp-proof lp-ui ${className}`} role="img" aria-label={label}>
      <div aria-hidden="true">{children}</div>
    </figure>
  )
}

const HERO_ROWS = [
  {
    id: "CVE-2026-44494",
    title: "axios Vulnerable to Full Man-in-the-Middle via Prototype Pollution…",
    pkg: "axios",
    have: "1.12.1",
    fix: "1.16.0",
  },
  {
    id: "CVE-2026-39364",
    title: "Vite: `server.fs.deny` bypassed with queries",
    pkg: "vite",
    have: "7.1.2",
    fix: "7.3.2",
  },
  {
    id: "CVE-2026-44488",
    title: "Allocation of Resources Without Limits or Throttling in Axios",
    pkg: "axios",
    have: "1.12.1",
    fix: "1.16.0",
  },
  {
    id: "CVE-2026-45623",
    title: "PostCSS: Arbitrary file read and information disclosure via…",
    pkg: "postcss",
    have: "8.5.6",
    fix: "8.5.12",
  },
]

export function HeroProof() {
  return (
    <Panel
      className="lp-hero-ui"
      label="Peregrinet listing four high-severity advisories that hit a project, each with the installed version struck through and the version that fixes it"
    >
      <div className="lp-ui__head">
        <h3>Affecting your projects</h3>
        <p>19 known vulnerabilities across 1 project.</p>
      </div>
      <ul className="lp-ui__rows">
        {HERO_ROWS.map((row, i) => (
          <li key={row.id} className="lp-hit lp-rise" style={{ ["--i" as string]: i }}>
            <Sev level="high" />
            <div className="lp-hit__body">
              <span className="lp-hit__id lp-measured">{row.id}</span>
              <span className="lp-hit__title">{row.title}</span>
              <span className="lp-hit__fix lp-measured">
                <span className="lp-hit__pkg">{row.pkg}</span>{" "}
                <s className="lp-old">{row.have}</s>{" "}
                <strong className="lp-new">{row.fix}</strong>
              </span>
            </div>
          </li>
        ))}
      </ul>
    </Panel>
  )
}

const TABLE_ROWS: { id: string; title: string; level: Severity; cvss: string }[] = [
  { id: "CVE-2026-105769", title: "kaniko can send the build’s Azure…", level: "critical", cvss: "9.3" },
  { id: "CVE-2026-12411", title: "lxd allows Cross-guest volume hijack", level: "high", cvss: "8.4" },
]

export function TableRows() {
  return (
    <div className="lp-mini" role="img" aria-label="Rows from the vulnerability explorer with id, title, severity and CVSS">
      <table className="lp-table" aria-hidden="true">
        <thead>
          <tr>
            <th scope="col">ID</th>
            <th scope="col">Title</th>
            <th scope="col">Severity</th>
            <th scope="col">CVSS</th>
          </tr>
        </thead>
        <tbody>
          {TABLE_ROWS.map((row) => (
            <tr key={row.id}>
              <td className="lp-measured">{row.id}</td>
              <td>{row.title}</td>
              <td><Sev level={row.level} /></td>
              <td className="lp-measured">{row.cvss}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

const FALLBACK_INCIDENTS = [
  { vendor: "npm", title: "View package and auth outage" },
  { vendor: "Docker", title: "Degraded performance on Docker Hub" },
]

/** A pass must be taller than the 240px window (rows are about 56px), or the loop would show a gap. */
const MIN_ROWS_PER_PASS = 6

/**
 * A slow vertical ticker of recent incidents from public status pages. The list is repeated until one pass
 * fills the window, then rendered twice so the loop is seamless: there is never an empty stretch, however
 * few incidents there are. Repeats are hidden from assistive tech and from the reduced-motion view.
 */
export function IncidentTicker({ incidents }: { incidents?: { vendor: string; title: string }[] }) {
  const real = incidents && incidents.length > 0 ? incidents : FALLBACK_INCIDENTS
  const rows = Array.from({ length: Math.max(real.length, MIN_ROWS_PER_PASS) }, (_, i) => ({
    ...real[i % real.length],
    repeat: i >= real.length,
  }))
  const label = `Recent incidents: ${real.slice(0, 3).map((i) => `${i.vendor}, ${i.title}`).join("; ")}`

  return (
    <div className="lp-ticker" role="img" aria-label={label}>
      <div className="lp-ticker__track" style={{ ["--lp-ticker-rows" as string]: rows.length }} aria-hidden="true">
        {[0, 1].map((pass) => (
          <ul key={pass} className="lp-ticker__pass" data-copy={pass === 1 ? "" : undefined}>
            {rows.map((row, i) => (
              <li key={i} className="lp-ticker__item" data-repeat={row.repeat ? "" : undefined}>
                <span className="lp-chip lp-measured">{row.vendor}</span>
                <span>{row.title}</span>
              </li>
            ))}
          </ul>
        ))}
      </div>
    </div>
  )
}

/** The one line that keeps a project current: CI sends the lockfile to a token, nothing reads the repository. */
export function PushLine() {
  return (
    <pre className="lp-term" tabIndex={0} aria-label="A curl command that sends a lockfile from CI" data-reveal="type">
      <code>
        <span className="lp-term__line" style={{ ["--i" as string]: 0 }}>curl -fsS -X PUT peregrinet.com/api/ingest \</span>
        <span className="lp-term__line" style={{ ["--i" as string]: 1 }}>  -H &quot;Authorization: Bearer $TOKEN&quot; \</span>
        <span className="lp-term__line" style={{ ["--i" as string]: 2 }}>  -F files=@package-lock.json</span>
      </code>
    </pre>
  )
}

const TRIAGE_ROWS = [
  { id: "GHSA-9c47-m6qq-7p4h", decision: "Snoozed 30 days", note: "Fix lands in the next release" },
  { id: "CVE-2026-12411", decision: "Ignored", note: "Dev dependency, never shipped" },
  { id: "GHSA-hhq3-ff78-jv3g", decision: "Acknowledged", note: "Ticket opened" },
]

/** What a triaged finding looks like: the decision, and the note that explains it. */
export function TriageRows() {
  return (
    <div className="lp-mini" role="img" aria-label="Triaged findings, each with a decision and a note">
      <table className="lp-table" aria-hidden="true">
        <thead>
          <tr>
            <th scope="col">Finding</th>
            <th scope="col">Decision</th>
            <th scope="col">Note</th>
          </tr>
        </thead>
        <tbody>
          {TRIAGE_ROWS.map((row) => (
            <tr key={row.id}>
              <td className="lp-measured">{row.id}</td>
              <td><span className="lp-chip">{row.decision}</span></td>
              <td>{row.note}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

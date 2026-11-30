import { Suspense } from "react"
import Link from "next/link"
import { LogoMark } from "@/components/brand/logo-mark"
import "./landing.css"
import { FollowTile, MotionRoot, ScrollBar, Story, TryIt } from "./motion"
import { HeroProof, IncidentTicker, PushLine, TableRows, TriageRows } from "./proofs"
import type { PublicStats } from "@/lib/api/public-stats"

/** Streamed in as the stats arrive, so a slow API never holds up the rest of the page. */
async function PickupCount({ stats }: { stats: Promise<PublicStats | null> }) {
  const data = await stats
  if (!data || data.vulnerabilitiesPickedUp <= 0) return null
  return (
    <p className="lp-pickup">
      <strong className="lp-measured">{data.vulnerabilitiesPickedUp.toLocaleString("en-GB")}</strong>{" "}
      vulnerabilities picked up so far
    </p>
  )
}

async function LiveIncidentTicker({ stats }: { stats: Promise<PublicStats | null> }) {
  return <IncidentTicker incidents={(await stats)?.recentIncidents} />
}

export function Landing({ stats }: { stats: Promise<PublicStats | null> }) {
  return (
    <MotionRoot>
      <header className="lp-nav">
        <div className="lp-container lp-nav__bar">
          <Link href="/" className="lp-brand" aria-label="Peregrinet home">
            <LogoMark size={28} />
            <span>Peregrinet</span>
          </Link>
          <nav className="lp-nav__links" aria-label="Page sections">
            <a href="#how">How it works</a>
            <a href="#try">Try it</a>
            <a href="#toolbox">Toolbox</a>
          </nav>
          <div className="lp-nav__cta">
            <Link href="/login" className="lp-btn lp-btn--sm">Sign in</Link>
            <Link href="/register" className="lp-btn lp-btn--sm lp-btn--primary">Create account</Link>
          </div>
        </div>
        <ScrollBar />
      </header>

      <main>
        <section className="lp-hero">
          <div className="lp-container lp-hero__grid">
            <div className="lp-hero__text">
              <h1>Stop finding CVEs on Twitter.</h1>
              <p className="lp-lead">
                Peregrinet ranks every advisory against the packages you actually run.
              </p>
              <div className="lp-actions">
                <Link href="/register" className="lp-btn lp-btn--primary">Create account</Link>
                <Link href="/login" className="lp-btn">Sign in</Link>
              </div>
              <p className="lp-terms">Free to use. Sign in with email or GitHub. Your lockfile is read, never stored.</p>
              <Suspense fallback={<p className="lp-pickup" aria-hidden="true">&nbsp;</p>}>
                <PickupCount stats={stats} />
              </Suspense>
            </div>
            <HeroProof />
          </div>
        </section>

        <Story />

        <section className="lp-try" id="try">
          <div className="lp-container lp-try__grid">
            <div className="lp-try__text" data-reveal>
              <h2>Take it for a spin.</h2>
              <p className="lp-lead">A sample file, three real advisories. Your own files are one account away.</p>
              <Link href="/register" className="lp-btn">Check your own</Link>
            </div>
            <TryIt />
          </div>
        </section>

        <section className="lp-toolbox" id="toolbox">
          <div className="lp-container">
            <h2 data-reveal>The rest of the toolbox.</h2>
            <div className="lp-bento">
              <article className="lp-tile lp-tile--wide" data-reveal style={{ ["--i" as string]: 0 }}>
                <h3>Every advisory, one table.</h3>
                <TableRows />
              </article>

              <article className="lp-tile" data-reveal style={{ ["--i" as string]: 1 }}>
                <h3>Know when npm is down.</h3>
                <p>GitHub, npm, PyPI, Cloudflare, Docker.</p>
                <Suspense fallback={<IncidentTicker />}>
                  <LiveIncidentTicker stats={stats} />
                </Suspense>
              </article>

              <article className="lp-tile" data-reveal style={{ ["--i" as string]: 2 }}>
                <h3>Follow what you run.</h3>
                <FollowTile />
              </article>

              <article className="lp-tile lp-tile--wide lp-tile--code" data-reveal style={{ ["--i" as string]: 3 }}>
                <h3>Stays current from CI.</h3>
                <p>No repository access. Your pipeline sends the lockfile to a token that can only update one project.</p>
                <PushLine />
              </article>

              <article className="lp-tile" data-reveal style={{ ["--i" as string]: 3 }}>
                <h3>Share with your team.</h3>
                <p>One list of projects, one set of triage decisions, alerts to each person&apos;s own phone or inbox.</p>
              </article>

              <article className="lp-tile lp-tile--wide" data-reveal style={{ ["--i" as string]: 3 }}>
                <h3>Decide once, stay quiet.</h3>
                <p>Acknowledge a finding, snooze it for 7, 30 or 90 days, or ignore it with a note. It leaves your counts and alerts, comes back when a snooze ends, and your team sees who decided and why.</p>
                <TriageRows />
              </article>

              <article className="lp-tile" data-reveal style={{ ["--i" as string]: 3 }}>
                <h3>Alerts that find you.</h3>
                <p>Push, ntfy, email or a webhook, sent once, batched or as a daily digest. Triaged findings stay silent.</p>
              </article>

              <article className="lp-tile lp-tile--wide" data-reveal style={{ ["--i" as string]: 3 }}>
                <h3>Pinned to an old release? Still covered.</h3>
                <p>Every advisory from the last 90 days, plus the full history of each package your projects use, so an old version is matched against old CVEs too.</p>
              </article>

            </div>
          </div>
        </section>

        <section className="lp-close">
          <div className="lp-container lp-close__grid">
            <h2 data-reveal>Find out what is in your lockfile.</h2>
            <div className="lp-actions" data-reveal style={{ ["--i" as string]: 1 }}>
              <Link href="/register" className="lp-btn lp-btn--primary">Create account</Link>
              <Link href="/login" className="lp-btn">Sign in</Link>
            </div>
          </div>
        </section>
      </main>

      <footer className="lp-footer">
        <div className="lp-container">
          <p>
            Advisories from OSV.dev, CISA KEV and FIRST EPSS. Incidents from public status pages.{" "}
            <Link href="/login" className="lp-link">Sign in</Link> or{" "}
            <Link href="/register" className="lp-link">create an account</Link>.
          </p>
        </div>
      </footer>
    </MotionRoot>
  )
}

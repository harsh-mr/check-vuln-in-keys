import { useAudience } from '../lib/audience';
import type { DoorTile } from '../lib/report-summary';
import { DoorMap } from './DoorMap';

/**
 * Home page explainer drawn instead of written: what a homepage-only checker
 * sees (one green door) versus what quantafeed shows (everything behind it).
 */

const FRONT: DoorTile = {
  key: 'front',
  label: 'acme.example',
  title: 'acme.example (homepage): quantum-safe',
  tone: 'good',
};

const ROOMS: DoorTile[] = [
  { key: 'www', label: 'www', title: 'www.acme.example: quantum-safe', tone: 'good' },
  { key: 'api', label: 'api', title: 'api.acme.example: outdated encryption', tone: 'bad' },
  { key: 'auth', label: 'auth', title: 'auth.acme.example: outdated encryption', tone: 'bad' },
  { key: 'vpn', label: 'vpn', title: 'vpn.acme.example: outdated encryption', tone: 'bad' },
  { key: 'mail', label: 'mail', title: 'mail.acme.example: outdated encryption', tone: 'bad' },
];

export function HomeDoorExample() {
  const { isSimple } = useAudience();

  return (
    <section className="home-door-example" aria-label="Example of what a scan shows">
      <div className="home-door-copy">
        <h2 className="home-door-title">
          {isSimple ? 'A green homepage can hide old locks' : 'The edge passes. The surface behind it may not.'}
        </h2>
        <p className="home-door-desc">
          {isSimple
            ? 'We check every address behind the homepage, plus your email and the apps you use.'
            : 'Raw TLS 1.3 handshakes against the apex and every discovered subdomain, plus DNSSEC, DKIM, MTA-STS and SaaS endpoints.'}
        </p>
      </div>
      <div className="home-door-visual">
        <DoorMap front={FRONT} rooms={ROOMS} ariaLabel="Example: acme.example and the addresses behind it" />
      </div>
    </section>
  );
}

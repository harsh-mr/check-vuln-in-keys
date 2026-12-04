import { HelpCircle, Lock, LockOpen } from 'lucide-react';
import type { AreaTone, DoorTile, StripSegment } from '../lib/report-summary';

/**
 * The product's core idea drawn literally: the homepage is the front door, and
 * every other address sits behind it. Closed lock = quantum-safe, open lock =
 * outdated, dashed = couldn't be checked (or still checking).
 */

function ToneIcon({ tone, size }: { tone: AreaTone; size: number }) {
  if (tone === 'pending') return <span className="spinner" aria-hidden="true" />;
  if (tone === 'good') return <Lock size={size} strokeWidth={2} aria-hidden="true" />;
  if (tone === 'unknown') return <HelpCircle size={size} strokeWidth={1.9} aria-hidden="true" />;
  return <LockOpen size={size} strokeWidth={2} aria-hidden="true" />;
}

interface DoorMapProps {
  front: DoorTile;
  rooms: DoorTile[];
  /** Still discovering addresses: show a placeholder room. */
  discovering?: boolean;
  /** Shown when the scan finished without finding other addresses. */
  emptyRooms?: string;
  onOpen?: () => void;
  ariaLabel?: string;
}

export function DoorMap({ front, rooms, discovering = false, emptyRooms, onOpen, ariaLabel }: DoorMapProps) {
  const Tag = onOpen ? 'button' : 'div';
  const outdated = rooms.filter((r) => r.tone === 'bad').length;
  const safe = rooms.filter((r) => r.tone === 'good').length;

  return (
    <figure className="door-map" aria-label={ariaLabel ?? 'Your web addresses'}>
      <Tag
        {...(onOpen ? { type: 'button' as const, onClick: onOpen } : {})}
        className="door door-front"
        data-tone={front.tone}
        title={front.title}
        aria-label={front.title}
      >
        <ToneIcon tone={front.tone} size={18} />
        <span className="door-front-text">
          <span className="door-front-role">Homepage</span>
          <span className="door-label">{front.label}</span>
        </span>
      </Tag>

      <div className="door-rail" aria-hidden="true" />

      <div className="door-rooms">
        <div className="door-rooms-head">
          {rooms.length > 0
            ? outdated > 0
              ? `Behind it: ${outdated} of ${rooms.length} outdated`
              : safe === rooms.length
                ? `Behind it: all ${rooms.length} safe`
                : `Behind it: ${safe} of ${rooms.length} safe`
            : discovering
              ? 'Looking for addresses behind it…'
              : emptyRooms ?? 'No other addresses found'}
        </div>
        <ul className="door-room-list">
          {rooms.map((room) => (
            <li key={room.key}>
              <Tag
                {...(onOpen ? { type: 'button' as const, onClick: onOpen } : {})}
                className="door"
                data-tone={room.tone}
                title={room.title}
                aria-label={room.title}
              >
                <ToneIcon tone={room.tone} size={13} />
                <span className="door-label">{room.label}</span>
              </Tag>
            </li>
          ))}
          {discovering && (
            <li>
              <span className="door door-placeholder" data-tone="pending">
                <span className="spinner" aria-hidden="true" />
              </span>
            </li>
          )}
        </ul>
      </div>
    </figure>
  );
}

/** The same checks as a strip, drawn as labelled lock tiles (used at the top of detail tabs). */
export function CheckTiles({
  segments,
  label,
  caption,
}: {
  segments: StripSegment[];
  label: string;
  caption?: string;
}) {
  if (segments.length === 0) return null;
  return (
    <figure className="check-tiles" aria-label={label}>
      {caption && <figcaption className="door-rooms-head">{caption}</figcaption>}
      <ul className="door-room-list">
        {segments.map((seg) => (
          <li key={seg.key}>
            <span className="door" data-tone={seg.tone} title={seg.title}>
              <ToneIcon tone={seg.tone} size={13} />
              <span className="door-label">{seg.short}</span>
              <span className="sr-only">{seg.title}</span>
            </span>
          </li>
        ))}
      </ul>
    </figure>
  );
}

/** A row of segments, one per thing checked, colored by status. */
export function SegmentStrip({
  segments,
  empty,
  label,
}: {
  segments: StripSegment[];
  empty?: string;
  label: string;
}) {
  if (segments.length === 0) {
    return <span className="strip-empty">{empty ?? '—'}</span>;
  }
  return (
    <span className="strip" role="img" aria-label={`${label}: ${segments.map((s) => s.title).join('; ')}`}>
      {segments.map((seg) => (
        <span key={seg.key} className="strip-seg" data-tone={seg.tone} title={seg.title} />
      ))}
    </span>
  );
}

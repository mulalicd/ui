/**
 * Six large, softly blurred, compositor-only drifting gradient orbs
 * providing the SIPHON warm-cream (Light) / deep-black (Dark) atmosphere.
 */
export function AmbientBackdrop() {
  return (
    <div className="siphon-backdrop" aria-hidden="true">
      <div className="siphon-orb siphon-orb-1" />
      <div className="siphon-orb siphon-orb-2" />
      <div className="siphon-orb siphon-orb-3" />
      <div className="siphon-orb siphon-orb-4" />
      <div className="siphon-orb siphon-orb-5" />
      <div className="siphon-orb siphon-orb-6" />
    </div>
  );
}

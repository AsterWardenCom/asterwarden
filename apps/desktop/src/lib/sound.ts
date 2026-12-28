import type { ApprovalSoundPreset } from '../types';

let sharedAudioCtx: AudioContext | null = null;

function getAudioContext(): AudioContext | null {
  if (typeof window === 'undefined') return null;
  const Ctx =
    window.AudioContext ||
    (window as unknown as { webkitAudioContext?: typeof AudioContext }).webkitAudioContext;
  if (!Ctx) return null;
  if (!sharedAudioCtx || sharedAudioCtx.state === 'closed') {
    sharedAudioCtx = new Ctx();
  }
  return sharedAudioCtx;
}

/**
 * Play a very subtle, non-intrusive acoustic chime via Web Audio API
 * for unlocked approval prompts (SSH Agent signing, Login-with-Device).
 */
export function playApprovalSound(preset: ApprovalSoundPreset = 'soft_chime'): void {
  if (preset === 'off') return;
  const ctx = getAudioContext();
  if (!ctx) return;

  const trigger = () => {
    const now = ctx.currentTime;

    if (preset === 'soft_chime') {
      // Two clear, gentle chime tones (E5 -> B5) with subtle harmonic shimmer so they remain audible on speakers
      const notes = [
        { freq: 659.25, start: 0, dur: 0.36, gain: 0.48 },
        { freq: 1318.51, start: 0, dur: 0.24, gain: 0.09 },
        { freq: 987.77, start: 0.085, dur: 0.44, gain: 0.42 },
        { freq: 1975.53, start: 0.085, dur: 0.28, gain: 0.07 },
      ];
      for (const n of notes) {
        const osc = ctx.createOscillator();
        const amp = ctx.createGain();
        osc.type = 'sine';
        osc.frequency.setValueAtTime(n.freq, now + n.start);
        amp.gain.setValueAtTime(0.0001, now + n.start);
        amp.gain.linearRampToValueAtTime(n.gain, now + n.start + 0.012);
        amp.gain.exponentialRampToValueAtTime(0.0001, now + n.start + n.dur);
        osc.connect(amp);
        amp.connect(ctx.destination);
        osc.start(now + n.start);
        osc.stop(now + n.start + n.dur + 0.02);
      }
      return;
    }

    if (preset === 'water_drop') {
      // Clear, pleasant upward pitch-bend droplet
      const osc = ctx.createOscillator();
      const amp = ctx.createGain();
      osc.type = 'sine';
      osc.frequency.setValueAtTime(620, now);
      osc.frequency.exponentialRampToValueAtTime(1040, now + 0.095);
      amp.gain.setValueAtTime(0.0001, now);
      amp.gain.linearRampToValueAtTime(0.52, now + 0.01);
      amp.gain.exponentialRampToValueAtTime(0.0001, now + 0.28);
      osc.connect(amp);
      amp.connect(ctx.destination);
      osc.start(now);
      osc.stop(now + 0.3);
      return;
    }

    if (preset === 'subtle_tap') {
      // Crisp, warm tactile double-tap pulse
      const taps = [
        { start: 0, f0: 560, f1: 390, dur: 0.12, gain: 0.55 },
        { start: 0.085, f0: 660, f1: 480, dur: 0.13, gain: 0.4 },
      ];
      for (const t of taps) {
        const osc = ctx.createOscillator();
        const amp = ctx.createGain();
        osc.type = 'triangle';
        osc.frequency.setValueAtTime(t.f0, now + t.start);
        osc.frequency.exponentialRampToValueAtTime(t.f1, now + t.start + 0.065);
        amp.gain.setValueAtTime(0.0001, now + t.start);
        amp.gain.linearRampToValueAtTime(t.gain, now + t.start + 0.006);
        amp.gain.exponentialRampToValueAtTime(0.0001, now + t.start + t.dur);
        osc.connect(amp);
        amp.connect(ctx.destination);
        osc.start(now + t.start);
        osc.stop(now + t.start + t.dur + 0.02);
      }
    }
  };

  if (ctx.state === 'suspended') {
    ctx.resume().then(trigger).catch(() => {});
  } else {
    trigger();
  }
}

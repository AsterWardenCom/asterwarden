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
      // Two airy pure sine tones (E5 -> B5), very gentle gain & smooth envelope
      const notes = [
        { freq: 659.25, start: 0, dur: 0.28, gain: 0.055 },
        { freq: 987.77, start: 0.075, dur: 0.34, gain: 0.045 },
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
      // Gentle upward pitch-bend droplet
      const osc = ctx.createOscillator();
      const amp = ctx.createGain();
      osc.type = 'sine';
      osc.frequency.setValueAtTime(620, now);
      osc.frequency.exponentialRampToValueAtTime(980, now + 0.085);
      amp.gain.setValueAtTime(0.0001, now);
      amp.gain.linearRampToValueAtTime(0.06, now + 0.01);
      amp.gain.exponentialRampToValueAtTime(0.0001, now + 0.21);
      osc.connect(amp);
      amp.connect(ctx.destination);
      osc.start(now);
      osc.stop(now + 0.23);
      return;
    }

    if (preset === 'subtle_tap') {
      // Ultra-brief soft wooden tactile pulse
      const osc = ctx.createOscillator();
      const amp = ctx.createGain();
      osc.type = 'triangle';
      osc.frequency.setValueAtTime(480, now);
      osc.frequency.exponentialRampToValueAtTime(340, now + 0.06);
      amp.gain.setValueAtTime(0.0001, now);
      amp.gain.linearRampToValueAtTime(0.065, now + 0.006);
      amp.gain.exponentialRampToValueAtTime(0.0001, now + 0.09);
      osc.connect(amp);
      amp.connect(ctx.destination);
      osc.start(now);
      osc.stop(now + 0.11);
    }
  };

  if (ctx.state === 'suspended') {
    ctx.resume().then(trigger).catch(() => {});
  } else {
    trigger();
  }
}

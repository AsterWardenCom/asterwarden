import type { ApprovalSoundPreset } from '../types';

type PlayablePreset = Exclude<ApprovalSoundPreset, 'off'>;

const SOUND_FILES: Record<PlayablePreset, string> = {
  soft_chime: './sounds/soft_chime.wav',
  water_drop: './sounds/water_drop.wav',
  subtle_tap: './sounds/subtle_tap.wav',
};

const preloadedAudio = new Map<PlayablePreset, HTMLAudioElement>();
let lastPlayedAt = 0;

// Each WAV starts with a 280ms sub-audible (-66 dBFS) wake-up pre-roll so
// Windows WASAPI / Realtek anti-pop / USB DAC / Bluetooth amplifiers finish
// unmuting before note 1 begins. Skip the pre-roll on rapid back-to-back clicks.
const WAKE_SKIP_OFFSET_SEC = 0.26;
const AUDIO_WARM_WINDOW_MS = 2200;

function resolveSoundUrl(preset: PlayablePreset): string {
  return new URL(SOUND_FILES[preset], window.location.href).href;
}

function getOrCreateAudio(preset: PlayablePreset): HTMLAudioElement | null {
  if (typeof window === 'undefined' || typeof Audio === 'undefined') return null;
  let el = preloadedAudio.get(preset);
  if (!el) {
    el = new Audio(resolveSoundUrl(preset));
    el.preload = 'auto';
    el.volume = 1;
    el.load();
    preloadedAudio.set(preset, el);
  }
  return el;
}

/**
 * Eagerly preloads bundled WAV approval chimes into memory so the very first
 * approval prompt plays cleanly without waiting for disk/stream initialization.
 */
export function warmupApprovalAudio(): void {
  if (typeof window === 'undefined' || typeof Audio === 'undefined') return;
  for (const preset of Object.keys(SOUND_FILES) as PlayablePreset[]) {
    getOrCreateAudio(preset);
  }
}

/**
 * Play a bundled WAV acoustic chime for unlocked approval prompts
 * (SSH Agent signing, Login-with-Device). Uses HTMLAudioElement with a 280ms
 * sub-audible wake-up pre-roll baked into each WAV so sleeping hardware audio
 * endpoints never attenuate or clip the first note.
 */
export function playApprovalSound(preset: ApprovalSoundPreset = 'soft_chime'): void {
  if (preset === 'off') return;
  const base = getOrCreateAudio(preset);
  if (!base) return;

  try {
    const now = Date.now();
    const isWarm = now - lastPlayedAt <= AUDIO_WARM_WINDOW_MS;
    lastPlayedAt = now;

    // If the cached element is currently mid-playback, clone it so rapid prompts don't cut off
    const player =
      !base.paused && !base.ended
        ? (base.cloneNode(true) as HTMLAudioElement)
        : base;
    player.volume = 1;
    player.currentTime = isWarm ? WAKE_SKIP_OFFSET_SEC : 0;
    void player.play().catch(() => {});
  } catch {
    // ignore playback failures on headless/muted hosts
  }
}

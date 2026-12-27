import React, { useEffect, useState } from 'react';

interface DecryptedTextProps {
  text: string;
  speed?: number;
  className?: string;
  encryptedClassName?: string;
}

const CHARS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789#$%&*+=-';

/**
 * React Bits DecryptedText — cipher-scrambling text reveal.
 * Ideal for zero-knowledge cryptographic identity; respects prefers-reduced-motion.
 */
export const DecryptedText: React.FC<DecryptedTextProps> = ({
  text,
  speed = 28,
  className = '',
  encryptedClassName = 'text-cyan-400/80',
}) => {
  const [revealedCount, setRevealedCount] = useState<number>(() => {
    if (typeof window !== 'undefined' && window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
      return text.length;
    }
    return 0;
  });
  const [tick, setTick] = useState(0);

  useEffect(() => {
    const reduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    if (reduced) {
      setRevealedCount(text.length);
      return;
    }
    setRevealedCount(0);
    let step = 0;
    const total = text.length;
    const timer = window.setInterval(() => {
      step += 1;
      setTick((v) => v + 1);
      if (step >= 2) {
        setRevealedCount((prev) => {
          const next = Math.min(total, prev + Math.max(1, Math.ceil(total / 22)));
          if (next >= total) window.clearInterval(timer);
          return next;
        });
      }
    }, speed);
    return () => window.clearInterval(timer);
  }, [text, speed]);

  return (
    <span className={className} aria-label={text}>
      <span aria-hidden="true">
        {Array.from(text).map((ch, idx) => {
          if (ch === ' ' || ch === '\n' || idx < revealedCount) {
            return <React.Fragment key={idx}>{ch}</React.Fragment>;
          }
          const scramble = CHARS[(idx * 7 + tick * 13) % CHARS.length];
          return (
            <span key={idx} className={encryptedClassName}>
              {scramble}
            </span>
          );
        })}
      </span>
    </span>
  );
};

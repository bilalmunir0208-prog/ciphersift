import React, { useEffect, useState } from 'react';

const DEFAULT_PHRASES = [
  'See the Threat. Decode the Risk.',
  'Detect Phishing & Malicious URLs in Real Time.',
  'Uncover Hidden Steganography & Synthetic Media.',
  'Zero-Trust Cryptography & Digital Forensics.',
];

interface TypewriterTaglineProps {
  phrases?: string[];
  typingSpeedMs?: number;
  deletingSpeedMs?: number;
  pauseAfterTypeMs?: number;
  className?: string;
}

export function TypewriterTagline({
  phrases = DEFAULT_PHRASES,
  typingSpeedMs = 52,
  deletingSpeedMs = 28,
  pauseAfterTypeMs = 2200,
  className = '',
}: TypewriterTaglineProps) {
  const [phraseIndex, setPhraseIndex] = useState(0);
  const [displayText, setDisplayText] = useState('');
  const [isDeleting, setIsDeleting] = useState(false);

  useEffect(() => {
    const currentPhrase = phrases[phraseIndex % phrases.length] ?? '';
    let timeoutId: number;

    if (!isDeleting && displayText === currentPhrase) {
      timeoutId = window.setTimeout(() => setIsDeleting(true), pauseAfterTypeMs);
    } else if (isDeleting && displayText === '') {
      timeoutId = window.setTimeout(() => {
        setIsDeleting(false);
        setPhraseIndex((prev) => (prev + 1) % phrases.length);
      }, 320);
    } else {
      const nextText = isDeleting
        ? currentPhrase.slice(0, displayText.length - 1)
        : currentPhrase.slice(0, displayText.length + 1);
      timeoutId = window.setTimeout(
        () => setDisplayText(nextText),
        isDeleting ? deletingSpeedMs : typingSpeedMs
      );
    }

    return () => window.clearTimeout(timeoutId);
  }, [displayText, isDeleting, phraseIndex, phrases, typingSpeedMs, deletingSpeedMs, pauseAfterTypeMs]);

  return (
    <div
      className={`min-h-[2.25rem] sm:min-h-[2.75rem] flex items-center font-mono text-lg sm:text-2xl lg:text-[26px] font-semibold tracking-tight text-[#2dd4bf] ${className}`}
      aria-live="polite"
    >
      <span>{displayText}</span>
      <span
        aria-hidden="true"
        className="ml-0.5 inline-block text-[#14b8a6] font-light animate-cursor-blink select-none"
      >
        |
      </span>
    </div>
  );
}

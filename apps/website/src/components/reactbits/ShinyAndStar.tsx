import React from 'react';

interface ShinyTextProps {
  children: React.ReactNode;
  className?: string;
}

/**
 * React Bits ShinyText — subtle metallic light sweep across badges and highlights.
 */
export const ShinyText: React.FC<ShinyTextProps> = ({ children, className = '' }) => (
  <span className={`rb-shiny-text ${className}`}>{children}</span>
);

interface StarBorderProps {
  children: React.ReactNode;
  className?: string;
  color?: string;
  as?: 'a' | 'button' | 'div';
  href?: string;
  onClick?: () => void;
}

/**
 * React Bits StarBorder — orbiting luminous border beam around flagship buttons/panels.
 */
export const StarBorder: React.FC<StarBorderProps> = ({
  children,
  className = '',
  color = '#38bdf8',
  as = 'div',
  href,
  onClick,
}) => {
  const inner = (
    <>
      <span
        aria-hidden="true"
        className="rb-star-beam-bottom"
        style={{
          background: `radial-gradient(circle, ${color}, transparent 16%)`,
        }}
      />
      <span
        aria-hidden="true"
        className="rb-star-beam-top"
        style={{
          background: `radial-gradient(circle, ${color}, transparent 16%)`,
        }}
      />
      <span className="relative z-10 inline-flex w-full items-center justify-center gap-2 rounded-[13px] bg-gradient-to-b from-blue-600 to-blue-700 px-6 py-3 text-sm font-bold text-white shadow-[inset_0_1px_0_rgba(255,255,255,0.22)] transition hover:from-blue-500 hover:to-blue-600">
        {children}
      </span>
    </>
  );

  const baseCls = `relative inline-block overflow-hidden rounded-[14px] p-[1px] bg-slate-800/90 shadow-[0_0_32px_rgba(37,99,235,0.32)] ${className}`;

  if (as === 'a') {
    return (
      <a href={href} className={baseCls}>
        {inner}
      </a>
    );
  }
  if (as === 'button') {
    return (
      <button type="button" onClick={onClick} className={`${baseCls} cursor-pointer`}>
        {inner}
      </button>
    );
  }
  return <div className={baseCls}>{inner}</div>;
};

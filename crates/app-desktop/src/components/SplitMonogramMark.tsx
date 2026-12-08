export function SplitMonogramMark({ size = 20 }: { size?: number }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 64 64"
      fill="none"
      aria-hidden="true"
      className="shrink-0"
    >
      <rect width="64" height="64" rx="14" fill="#1F6A71" />
      <path
        d="M0 14C0 6.268 6.268 0 14 0H34L22 64H14C6.268 64 0 57.732 0 50V14Z"
        fill="#4A342B"
      />
      <path
        d="M21 46L32 16H39L49 46H42.5L40 38.5H30.5L28 46H21ZM32.3 33H38.2L35.3 23.5L32.3 33Z"
        fill="#FCF8F2"
      />
      <rect x="44" y="16" width="7" height="7" rx="1.5" fill="#B02531" />
    </svg>
  );
}

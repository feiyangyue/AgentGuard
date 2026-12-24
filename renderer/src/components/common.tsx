import type { CSSProperties, ReactNode } from 'react';
import type { ProtoFinding } from '../types';

export function PageHead({ title, desc, actions }: { title: string; desc: string; actions?: ReactNode }) {
  return (
    <div className="page-head">
      <div><h1>{title}</h1><p>{desc}</p></div>
      {actions && <div className="actions">{actions}</div>}
    </div>
  );
}

export function Card({ children, className = '', style }: { children: ReactNode; className?: string; style?: CSSProperties }) {
  return <div className={'card ' + className} style={style}>{children}</div>;
}

export function CardHead({ title, hint }: { title: string; hint?: string }) {
  return (
    <div className="card-head">
      <h2>{title}</h2>
      {hint && <span className="hint">{hint}</span>}
    </div>
  );
}

export function BarRow({ label, value, max, color, width }: { label: string; value: number | string; max?: number; color?: string; width?: string }) {
  const pct = width ?? (max ? String(Math.min(100, Math.round((Number(value) / max) * 100))) : '0%');
  return (
    <div className="bar-row">
      <span className="lbl">{label}</span>
      <div className="bar-track"><div className="bar-fill" style={{ width: pct, background: color }} /></div>
      <span className="num">{value}</span>
    </div>
  );
}

export function FindingRow({ f, onClick, compact = false }: { f: ProtoFinding; onClick: () => void; compact?: boolean }) {
  return (
    <div className="finding" style={compact ? { padding: '9px 10px', marginBottom: 6 } : undefined} onClick={onClick}>
      <span className={'tag ' + f.sevCls}>{f.sev}</span>
      <div className="f-main">
        <div className="f-title" style={compact ? { fontSize: 12 } : undefined}>{f.title}</div>
        <div className="f-sub">
          <span>{f.id}</span><span>{f.agent}</span>{!compact && <span>{f.owasp}</span>}
        </div>
      </div>
      {!compact && <span className="tag tag-gray">风险分 {f.score}</span>}
      <span className="f-arrow">&#8250;</span>
    </div>
  );
}

export function Ring({ value, color, size = 64 }: { value: number; color: string; size?: number }) {
  const r = size === 64 ? 26 : 27;
  const c = size === 64 ? 32 : 35;
  const circumference = 2 * Math.PI * r;
  const dash = Math.max(0, Math.round((value / 100) * circumference));
  return (
    <svg className={size === 64 ? 'kpi-ring' : 'donut-inline'} viewBox={`0 0 ${size} ${size}`}>
      <circle cx={c} cy={c} r={r} fill="none" stroke="#e8eef7" strokeWidth={size === 64 ? 6 : 8} />
      <circle cx={c} cy={c} r={r} fill="none" stroke={color} strokeWidth={size === 64 ? 6 : 8}
        strokeLinecap="round" strokeDasharray={`${dash} ${circumference}`} transform={`rotate(-90 ${c} ${c})`} />
      <text x={c} y={c + 3} textAnchor="middle" fontSize={size === 64 ? 16 : 15} fontWeight="700" fill="#16223a">{value}</text>
    </svg>
  );
}

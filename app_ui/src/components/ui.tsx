import React from "react";
import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

export const Card: React.FC<{
  title?: React.ReactNode;
  subtitle?: React.ReactNode;
  action?: React.ReactNode;
  children: React.ReactNode;
  className?: string;
}> = ({ title, subtitle, action, children, className = "" }) => (
  <section
    className={cn(
      "rounded-xl border border-slate-800/90 bg-[#111927] p-5 shadow-lg shadow-black/20 transition-colors",
      className
    )}
  >
    {(title || action) && (
      <div className="mb-4 flex items-start justify-between gap-3">
        <div className="min-w-0 flex-1">
          {title && <h3 className="text-sm font-semibold tracking-tight text-slate-100">{title}</h3>}
          {subtitle && <p className="mt-0.5 text-xs text-slate-400">{subtitle}</p>}
        </div>
        {action && <div className="shrink-0">{action}</div>}
      </div>
    )}
    {children}
  </section>
);

export type BadgeTone = "neutral" | "ok" | "warn" | "danger" | "info" | "accent" | "purple";

export const Badge: React.FC<{
  label: React.ReactNode;
  tone?: BadgeTone;
  className?: string;
}> = ({ label, tone = "neutral", className }) => {
  const map: Record<BadgeTone, string> = {
    neutral: "border-slate-700/80 bg-slate-800/80 text-slate-300",
    ok: "border-emerald-500/30 bg-emerald-500/10 text-emerald-300",
    warn: "border-amber-500/30 bg-amber-500/10 text-amber-300",
    danger: "border-rose-500/35 bg-rose-500/15 text-rose-300",
    info: "border-sky-500/30 bg-sky-500/10 text-sky-300",
    accent: "border-cyan-500/35 bg-cyan-500/10 text-cyan-300",
    purple: "border-indigo-500/35 bg-indigo-500/15 text-indigo-300",
  };
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1 whitespace-nowrap rounded-md border px-2 py-0.5 text-[11px] font-medium",
        map[tone],
        className
      )}
    >
      {label}
    </span>
  );
};

export const SEVERITY_STYLES: Record<string, string> = {
  CRITICAL: "border-rose-500/50 bg-rose-500/20 text-rose-200",
  HIGH: "border-orange-500/45 bg-orange-500/15 text-orange-200",
  MEDIUM: "border-amber-500/40 bg-amber-500/15 text-amber-200",
  LOW: "border-emerald-500/35 bg-emerald-500/15 text-emerald-200",
  UNASSESSED: "border-slate-600/60 bg-slate-800 text-slate-300",
};

export const SeverityBadge: React.FC<{ severity?: string; className?: string }> = ({ severity, className }) => {
  const norm = (severity || "UNASSESSED").toUpperCase();
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 font-mono text-[10px] font-semibold tracking-wider",
        SEVERITY_STYLES[norm] || SEVERITY_STYLES.UNASSESSED,
        className
      )}
    >
      <span
        className={cn(
          "h-1.5 w-1.5 rounded-full",
          norm === "CRITICAL"
            ? "bg-rose-400"
            : norm === "HIGH"
            ? "bg-orange-400"
            : norm === "MEDIUM"
            ? "bg-amber-400"
            : norm === "LOW"
            ? "bg-emerald-400"
            : "bg-slate-400"
        )}
      />
      {norm}
    </span>
  );
};

export type ButtonVariant = "primary" | "secondary" | "ghost" | "danger" | "success" | "warn";

export interface ButtonProps extends React.ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: ButtonVariant;
  size?: "xs" | "sm" | "md";
}

export const Button: React.FC<ButtonProps> = ({
  variant = "secondary",
  size = "sm",
  className,
  children,
  ...props
}) => {
  const variants: Record<ButtonVariant, string> = {
    primary:
      "bg-cyan-600 text-white border border-cyan-500/50 hover:bg-cyan-500 shadow-sm shadow-cyan-950/50 focus-visible:ring-cyan-400",
    secondary:
      "bg-[#162032] text-slate-200 border border-slate-700 hover:bg-slate-800 hover:border-slate-600 focus-visible:ring-slate-400",
    ghost:
      "bg-transparent text-slate-300 border border-transparent hover:bg-slate-800/70 hover:text-slate-100 focus-visible:ring-slate-400",
    danger:
      "bg-rose-600/90 text-white border border-rose-500/50 hover:bg-rose-500 focus-visible:ring-rose-400",
    success:
      "bg-emerald-600/90 text-white border border-emerald-500/50 hover:bg-emerald-500 focus-visible:ring-emerald-400",
    warn:
      "bg-amber-500/15 text-amber-200 border border-amber-500/40 hover:bg-amber-500/25 focus-visible:ring-amber-400",
  };
  const sizes = {
    xs: "px-2.5 py-1 text-[11px] rounded-md",
    sm: "px-3.5 py-1.5 text-xs rounded-lg",
    md: "px-4 py-2 text-xs font-semibold rounded-lg",
  };
  return (
    <button
      {...props}
      className={cn(
        "inline-flex items-center justify-center gap-1.5 font-medium transition-all focus-visible:outline-none focus-visible:ring-2 disabled:pointer-events-none disabled:opacity-45",
        variants[variant],
        sizes[size],
        className
      )}
    >
      {children}
    </button>
  );
};

export const EmptyState: React.FC<{
  icon: React.ComponentType<{ className?: string }>;
  title: string;
  description: string;
  action?: React.ReactNode;
}> = ({ icon: Icon, title, description, action }) => (
  <div className="flex flex-col items-center justify-center rounded-xl border border-dashed border-slate-800 bg-[#0F1726]/60 px-6 py-12 text-center">
    <div className="flex h-11 w-11 items-center justify-center rounded-xl border border-slate-800 bg-[#162032] text-slate-400">
      <Icon className="h-5 w-5" />
    </div>
    <h4 className="mt-3 text-sm font-semibold text-slate-200">{title}</h4>
    <p className="mt-1 max-w-md text-xs text-slate-400">{description}</p>
    {action && <div className="mt-4">{action}</div>}
  </div>
);

export const SkeletonBlock: React.FC<{ className?: string }> = ({ className }) => (
  <div className={cn("animate-pulse rounded-lg bg-slate-800/70", className)} />
);

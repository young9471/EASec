"use client";

import * as React from "react";

import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { cn } from "@/lib/utils";

const SEVERITY_STYLES: Record<string, string> = {
  critical: "border-red-500/30 bg-red-500/10 text-red-300",
  high: "border-orange-500/30 bg-orange-500/10 text-orange-300",
  medium: "border-yellow-500/30 bg-yellow-500/10 text-yellow-200",
  low: "border-blue-500/30 bg-blue-500/10 text-blue-300",
  info: "border-border bg-muted text-muted-foreground",
};

const STATUS_STYLES: Record<string, string> = {
  completed: "border-emerald-500/30 bg-emerald-500/10 text-emerald-300",
  verified: "border-emerald-500/30 bg-emerald-500/10 text-emerald-300",
  confirmed: "border-emerald-500/30 bg-emerald-500/10 text-emerald-300",
  running: "border-blue-500/30 bg-blue-500/10 text-blue-300",
  queued: "border-blue-500/30 bg-blue-500/10 text-blue-300",
  executed: "border-blue-500/30 bg-blue-500/10 text-blue-300",
  no_finding: "border-border bg-muted text-muted-foreground",
  skipped: "border-border bg-muted text-muted-foreground",
  observed: "border-yellow-500/30 bg-yellow-500/10 text-yellow-200",
  failed: "border-red-500/30 bg-red-500/10 text-red-300",
  error: "border-red-500/30 bg-red-500/10 text-red-300",
};

export function SeverityBadge({ severity }: { severity?: string }) {
  const value = String(severity || "info").toLowerCase();
  return (
    <Badge variant="outline" className={cn("font-mono text-[10px] uppercase", SEVERITY_STYLES[value])}>
      {value}
    </Badge>
  );
}

export function StatusBadge({ status }: { status?: string }) {
  const value = String(status || "unknown");
  return (
    <Badge variant="outline" className={cn("font-mono text-[10px]", STATUS_STYLES[value])}>
      {value}
    </Badge>
  );
}

export function SafetyBadge({ safety }: { safety?: string }) {
  const value = String(safety || "unknown");
  const tone =
    value === "read_only"
      ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
      : value === "reversible"
        ? "border-yellow-500/30 bg-yellow-500/10 text-yellow-200"
        : value === "intrusive"
          ? "border-red-500/30 bg-red-500/10 text-red-300"
          : "border-border bg-muted text-muted-foreground";
  return (
    <Badge variant="outline" className={cn("font-mono text-[10px]", tone)}>
      {value}
    </Badge>
  );
}

export function OutcomeBadge({ outcome }: { outcome?: string }) {
  return <StatusBadge status={outcome || "unknown"} />;
}

export function StatCard({
  label,
  value,
  hint,
  accent,
}: {
  label: string;
  value: React.ReactNode;
  hint?: React.ReactNode;
  accent?: React.ReactNode;
}) {
  return (
    <Card>
      <CardHeader className="pb-2">
        <CardDescription>{label}</CardDescription>
        <CardTitle className="flex items-center gap-2 text-2xl">
          {value}
          {accent}
        </CardTitle>
      </CardHeader>
      {hint ? <CardContent className="text-xs text-muted-foreground">{hint}</CardContent> : null}
    </Card>
  );
}

export function SectionHeading({
  title,
  description,
  actions,
}: {
  title: React.ReactNode;
  description?: React.ReactNode;
  actions?: React.ReactNode;
}) {
  return (
    <div className="flex flex-wrap items-start justify-between gap-3">
      <div>
        <div className="flex items-center gap-2 text-base font-semibold">{title}</div>
        {description ? <p className="mt-1 text-xs text-muted-foreground">{description}</p> : null}
      </div>
      {actions ? <div className="flex flex-wrap items-center gap-2">{actions}</div> : null}
    </div>
  );
}

export function JsonBlock({ value, className }: { value: unknown; className?: string }) {
  const text =
    typeof value === "string" ? value : value === undefined ? "" : JSON.stringify(value, null, 2);
  return (
    <pre
      className={cn(
        "max-h-80 overflow-auto rounded-lg border bg-muted/40 p-3 font-mono text-[11px] leading-relaxed whitespace-pre-wrap break-all",
        className,
      )}
    >
      {text || "—"}
    </pre>
  );
}

export function fmtTime(value?: string | null): string {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return date.toLocaleString("zh-CN", { hour12: false });
}

export function fmtBytes(value?: number | null): string {
  if (!value || value < 0) return "—";
  if (value >= 1 << 30) return `${(value / (1 << 30)).toFixed(1)} GB`;
  if (value >= 1 << 20) return `${(value / (1 << 20)).toFixed(1)} MB`;
  if (value >= 1 << 10) return `${(value / (1 << 10)).toFixed(1)} KB`;
  return `${value} B`;
}

export function coveragePercent(done?: number, total?: number): number {
  if (!total || total <= 0) return 0;
  return Math.max(0, Math.min(100, Math.round(((done || 0) / total) * 100)));
}

export async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    return false;
  }
}
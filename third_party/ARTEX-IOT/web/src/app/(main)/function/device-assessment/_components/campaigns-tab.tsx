"use client";

import * as React from "react";

import {
  ArrowUpRightIcon,
  BugIcon,
  ChevronRightIcon,
  ClipboardCopyIcon,
  DownloadIcon,
  FileTextIcon,
  Loader2Icon,
  PlayIcon,
  RefreshCwIcon,
  SearchIcon,
  ShieldAlertIcon,
  TerminalIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { NativeSelect } from "@/components/ui/native-select";
import { Progress } from "@/components/ui/progress";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Spinner } from "@/components/ui/spinner";
import { Switch } from "@/components/ui/switch";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { http } from "@/lib/api";

import type { Campaign, CoverageItem, Finding, PocDetail } from "./types";
import {
  copyText,
  coveragePercent,
  fmtTime,
  JsonBlock,
  OutcomeBadge,
  SafetyBadge,
  SectionHeading,
  SeverityBadge,
  StatusBadge,
} from "./shared";

type CampaignResponse = { campaign?: Campaign; job?: Record<string, unknown> };

interface TaskLite {
  id: string;
  name?: string;
  description?: string;
  goal?: string;
  status?: string;
}

interface ImportResult {
  campaign_id: string;
  task_id: number;
  total: number;
  created: number;
  updated: number;
  skipped: number;
  errors?: string[];
}

function FindingCard({ finding }: { finding: Finding }) {
  return (
    <Card className="border-border/70">
      <CardHeader className="gap-2 pb-2">
        <div className="flex flex-wrap items-start justify-between gap-2">
          <div className="flex flex-wrap items-center gap-2">
            <SeverityBadge severity={finding.severity} />
            <StatusBadge status={finding.status} />
            <span className="font-mono text-[11px] text-muted-foreground">{finding.id}</span>
            <CardTitle className="text-sm">{finding.title}</CardTitle>
          </div>
          <div className="flex flex-wrap items-center gap-1">
            {finding.cvss_score != null ? (
              <Badge variant="outline" className="font-mono text-[10px]">
                CVSS {finding.cvss_score}
              </Badge>
            ) : null}
            <SafetyBadge safety={finding.safety} />
          </div>
        </div>
        {finding.component ? (
          <CardDescription className="break-all font-mono text-[11px]">{finding.component}</CardDescription>
        ) : null}
      </CardHeader>
      <CardContent className="space-y-2 text-xs">
        {finding.summary ? <p className="text-muted-foreground">{finding.summary}</p> : null}
        <div className="flex flex-wrap gap-1">
          {finding.verification?.verdict ? (
            <Badge
              variant="outline"
              className={
                finding.verification.verdict === "confirmed"
                  ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                  : "border-yellow-500/30 bg-yellow-500/10 text-yellow-200"
              }
            >
              PoC {finding.verification.verdict}
            </Badge>
          ) : null}
          {finding.poc_template ? (
            <Badge variant="outline" className="font-mono text-[10px]">
              {finding.poc_template}
            </Badge>
          ) : null}
          {(finding.evidence_ids || []).slice(0, 4).map((id) => (
            <Badge key={id} variant="outline" className="font-mono text-[10px]">
              {id}
            </Badge>
          ))}
          {finding.techniques?.map((technique) => (
            <Badge key={technique} variant="outline" className="font-mono text-[10px]">
              {technique}
            </Badge>
          ))}
        </div>
        {finding.remediation ? (
          <div className="rounded-md border border-emerald-500/20 bg-emerald-500/5 p-2">
            <span className="font-medium text-emerald-300">修复建议：</span>
            <span className="text-muted-foreground">{finding.remediation}</span>
          </div>
        ) : null}
        {finding.details && Object.keys(finding.details).length > 0 ? (
          <details className="rounded-md border bg-muted/20 p-2">
            <summary className="cursor-pointer text-[11px] text-muted-foreground">查看证据字段</summary>
            <JsonBlock value={finding.details} className="mt-2 max-h-60" />
          </details>
        ) : null}
      </CardContent>
    </Card>
  );
}

function PocPanel({
  campaign,
  findings,
  onChanged,
}: {
  campaign: Campaign;
  findings: Finding[];
  onChanged: () => Promise<void> | void;
}) {
  const pocFindings = findings.filter((item) => item.poc_template);
  const [selectedId, setSelectedId] = React.useState<string | null>(pocFindings[0]?.id || null);
  const [detail, setDetail] = React.useState<PocDetail | null>(null);
  const [loading, setLoading] = React.useState(false);
  const [verifying, setVerifying] = React.useState(false);
  const [error, setError] = React.useState("");

  React.useEffect(() => {
    if (!selectedId) {
      setDetail(null);
      return;
    }
    let disposed = false;
    setLoading(true);
    setError("");
    setDetail(null);
    http<PocDetail>(
      `/device-assessment/campaigns/${encodeURIComponent(campaign.id)}/poc/${encodeURIComponent(selectedId)}`,
    )
      .then((payload) => {
        if (!disposed) setDetail(payload);
      })
      .catch((err) => {
        if (!disposed) setError(String(err));
      })
      .finally(() => {
        if (!disposed) setLoading(false);
      });
    return () => {
      disposed = true;
    };
  }, [campaign.id, selectedId]);

  const selectedFinding = findings.find((item) => item.id === selectedId) || null;

  const verify = async () => {
    if (!selectedFinding) return;
    if (selectedFinding.safety === "intrusive") {
      toast.error("intrusive PoC 需要在“实机评估”中显式开启 allow_intrusive 后运行");
      return;
    }
    setVerifying(true);
    try {
      const result = await http<{ verdict: string; oracle?: Record<string, unknown> }>(
        `/device-assessment/campaigns/${encodeURIComponent(campaign.id)}/poc/${encodeURIComponent(selectedFinding.id)}/verify`,
        {
          method: "POST",
          body: JSON.stringify({
            target: campaign.target,
            allow_intrusive: false,
          }),
        },
      );
      toast.success(`重验结果：${result.verdict}`);
      setSelectedId(selectedFinding.id);
      const payload = await http<PocDetail>(
        `/device-assessment/campaigns/${encodeURIComponent(campaign.id)}/poc/${encodeURIComponent(selectedFinding.id)}`,
      );
      setDetail(payload);
      await onChanged();
    } catch (err) {
      toast.error(`验证失败：${String(err)}`);
    } finally {
      setVerifying(false);
    }
  };

  if (pocFindings.length === 0) {
    return <p className="text-xs text-muted-foreground">该任务没有生成 PoC。开启“自动验证 PoC”后重跑，或检查 finding 是否配置了 poc 模板。</p>;
  }

  return (
    <div className="grid gap-3 lg:grid-cols-[280px_1fr]">
      <Card className="h-fit">
        <CardHeader className="pb-2">
          <CardTitle className="text-sm">PoC 列表</CardTitle>
          <CardDescription>{pocFindings.length} 个脚本</CardDescription>
        </CardHeader>
        <CardContent className="space-y-1">
          {pocFindings.map((finding) => (
            <button
              key={finding.id}
              type="button"
              onClick={() => setSelectedId(finding.id)}
              className={`w-full rounded-md border p-2 text-left transition-colors ${
                selectedId === finding.id ? "border-blue-500/50 bg-blue-500/10" : "hover:bg-muted/40"
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono text-[11px]">{finding.id}</span>
                <SeverityBadge severity={finding.severity} />
              </div>
              <div className="mt-1 line-clamp-2 text-xs">{finding.title}</div>
              <div className="mt-1 flex items-center gap-1">
                {finding.verification?.verdict ? (
                  <Badge
                    variant="outline"
                    className={
                      finding.verification.verdict === "confirmed"
                        ? "border-emerald-500/30 bg-emerald-500/10 text-[10px] text-emerald-300"
                        : "border-yellow-500/30 bg-yellow-500/10 text-[10px] text-yellow-200"
                    }
                  >
                    {finding.verification.verdict}
                  </Badge>
                ) : (
                  <Badge variant="outline" className="text-[10px]">
                    unverified
                  </Badge>
                )}
              </div>
            </button>
          ))}
        </CardContent>
      </Card>

      <Card>
        <CardHeader className="pb-2">
          <SectionHeading
            title={
              <>
                <TerminalIcon className="size-4 text-muted-foreground" />
                {selectedFinding?.title || "PoC"}
              </>
            }
            description={
              selectedFinding
                ? `${selectedFinding.poc_template || "template"} · ${selectedFinding.safety || "unknown"}`
                : "选择一个 PoC"
            }
            actions={
              detail ? (
                <div className="flex gap-1">
                  <Button
                    size="sm"
                    variant="outline"
                    onClick={() => void verify()}
                    disabled={verifying || selectedFinding?.safety === "intrusive"}
                  >
                    {verifying ? <Loader2Icon className="size-3.5 animate-spin" /> : <PlayIcon className="size-3.5" />}
                    重验
                  </Button>
                  <Button
                    size="sm"
                    variant="outline"
                    onClick={async () => {
                      if (await copyText(detail.script || "")) toast.success("脚本已复制");
                      else toast.error("复制失败");
                    }}
                  >
                    <ClipboardCopyIcon className="size-3.5" />
                    复制
                  </Button>
                  <Button
                    size="sm"
                    variant="outline"
                    onClick={() => {
                      const blob = new Blob([detail.script || ""], { type: "text/x-python" });
                      const url = URL.createObjectURL(blob);
                      const anchor = document.createElement("a");
                      anchor.href = url;
                      anchor.download = `${selectedFinding?.id || "poc"}.py`;
                      anchor.click();
                      URL.revokeObjectURL(url);
                    }}
                  >
                    <DownloadIcon className="size-3.5" />
                  </Button>
                </div>
              ) : null
            }
          />
        </CardHeader>
        <CardContent className="space-y-3">
          {loading ? (
            <div className="flex items-center gap-2 py-8 text-sm text-muted-foreground">
              <Spinner />
              加载 PoC…
            </div>
          ) : error ? (
            <div className="rounded-lg border border-red-500/30 bg-red-500/5 p-2 text-xs text-red-300">{error}</div>
          ) : detail ? (
            <>
              <div className="flex flex-wrap items-center gap-2 text-xs">
                <Badge variant="outline" className="font-mono text-[10px]">
                  {detail.template || "—"}
                </Badge>
                <span className="break-all font-mono text-[11px] text-muted-foreground">{detail.path}</span>
              </div>
              {detail.verification ? (
                <div className="rounded-lg border p-3">
                  <div className="mb-2 flex flex-wrap items-center gap-2 text-xs">
                    <Badge
                      variant="outline"
                      className={
                        detail.verification.verdict === "confirmed"
                          ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                          : "border-yellow-500/30 bg-yellow-500/10 text-yellow-200"
                      }
                    >
                      {detail.verification.verdict || "unknown"}
                    </Badge>
                    <span className="text-muted-foreground">
                      exit {detail.verification.exit_code ?? "—"} · {detail.verification.duration_ms ?? "—"} ms ·{" "}
                      {fmtTime(detail.verification.verified_at)}
                    </span>
                  </div>
                  <JsonBlock value={detail.verification.oracle || {}} className="max-h-32" />
                  {detail.verification.stdout ? (
                    <pre className="mt-2 max-h-40 overflow-auto rounded-md bg-muted/40 p-2 font-mono text-[10px] whitespace-pre-wrap">
                      {detail.verification.stdout}
                    </pre>
                  ) : null}
                </div>
              ) : (
                <div className="rounded-lg border border-yellow-500/30 bg-yellow-500/5 p-2 text-xs text-yellow-200">
                  尚未验证。只读 PoC 可点击“重验”；intrusive PoC 需在启动评估时显式授权。
                </div>
              )}
              <pre className="max-h-[420px] overflow-auto rounded-lg border bg-muted/40 p-3 font-mono text-[10px] leading-relaxed">
                {detail.script || "—"}
              </pre>
            </>
          ) : (
            <p className="text-xs text-muted-foreground">选择一个 PoC 查看脚本。</p>
          )}
        </CardContent>
      </Card>
    </div>
  );
}

function CampaignDetailSheet({
  campaignId,
  open,
  onOpenChange,
  onChanged,
  defaultTaskId,
}: {
  campaignId: string | null;
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onChanged: () => Promise<void> | void;
  defaultTaskId?: number;
}) {
  const [campaign, setCampaign] = React.useState<Campaign | null>(null);
  const [findings, setFindings] = React.useState<Finding[]>([]);
  const [coverage, setCoverage] = React.useState<CoverageItem[]>([]);
  const [loading, setLoading] = React.useState(false);
  const [error, setError] = React.useState("");
  const [tab, setTab] = React.useState("findings");
  const [rebuilding, setRebuilding] = React.useState(false);
  const [exporting, setExporting] = React.useState(false);
  const [importOpen, setImportOpen] = React.useState(false);
  const [importing, setImporting] = React.useState(false);
  const [tasks, setTasks] = React.useState<TaskLite[]>([]);
  const [taskId, setTaskId] = React.useState("");
  const [updateStatus, setUpdateStatus] = React.useState(false);
  const [importResult, setImportResult] = React.useState<ImportResult | null>(null);
  const [loadingTasks, setLoadingTasks] = React.useState(false);

  const load = React.useCallback(async () => {
    if (!campaignId) return;
    setLoading(true);
    setError("");
    try {
      const campaignPayload = await http<CampaignResponse>(
        `/device-assessment/campaigns/${encodeURIComponent(campaignId)}`,
      );
      const job = campaignPayload.job as
        | { id?: string; status?: string; run_dir?: string; request?: { target?: string; mock?: boolean } }
        | undefined;
      const detail: Campaign =
        campaignPayload.campaign ||
        ({
          id: String(job?.id || campaignId),
          status: job?.status || "queued",
          target: job?.request?.target || "—",
          mode: job?.request?.mock ? "mock" : "live",
          profile: "排队中…",
          findings: 0,
          verified: 0,
          severity: {},
          coverage_total: 0,
          coverage_done: 0,
          report_ready: false,
        } satisfies Campaign);
      setCampaign(detail);
      const [findingRows, coverageRows] = await Promise.all([
        http<Finding[]>(`/device-assessment/campaigns/${encodeURIComponent(campaignId)}/findings`).catch(() => []),
        http<CoverageItem[]>(`/device-assessment/campaigns/${encodeURIComponent(campaignId)}/coverage`).catch(
          () => [],
        ),
      ]);
      setFindings(Array.isArray(findingRows) ? findingRows : []);
      setCoverage(Array.isArray(coverageRows) ? coverageRows : []);
    } catch (err) {
      setError(String(err));
      setCampaign(null);
    } finally {
      setLoading(false);
    }
  }, [campaignId]);

  React.useEffect(() => {
    if (open && campaignId) {
      setTab("findings");
      void load();
    }
  }, [open, campaignId, load]);

  const rebuildReport = async () => {
    if (!campaignId) return;
    setRebuilding(true);
    try {
      const result = await http<Record<string, unknown>>(
        `/device-assessment/campaigns/${encodeURIComponent(campaignId)}/report/build`,
        { method: "POST" },
      );
      toast.success(`报告已重建：${Object.keys(result).join(", ") || "ok"}`);
      await load();
      await onChanged();
    } catch (err) {
      toast.error(`重建失败：${String(err)}`);
    } finally {
      setRebuilding(false);
    }
  };

  const exportArtex = async () => {
    if (!campaignId) return;
    setExporting(true);
    try {
      const result = await http<{ findings?: number; components?: number; out?: string }>(
        `/device-assessment/campaigns/${encodeURIComponent(campaignId)}/export-artex`,
        { method: "POST" },
      );
      toast.success(`EASec 导出完成：${result.findings ?? 0} findings / ${result.components ?? 0} components`);
    } catch (err) {
      toast.error(`导出失败：${String(err)}`);
    } finally {
      setExporting(false);
    }
  };

  const openImport = async () => {
    setImportOpen(true);
    setImportResult(null);
    setTaskId(defaultTaskId ? String(defaultTaskId) : "");
    if (tasks.length > 0) return;
    setLoadingTasks(true);
    try {
      const payload = await http<{ tasks?: TaskLite[] }>("/tasks");
      setTasks(Array.isArray(payload.tasks) ? payload.tasks : []);
    } catch (err) {
      toast.error(`加载任务列表失败：${String(err)}`);
    } finally {
      setLoadingTasks(false);
    }
  };

  const importFindings = async () => {
    if (!campaignId) return;
    const parsedTaskId = taskId ? Number(taskId) : 0;
    if (taskId && (!Number.isInteger(parsedTaskId) || parsedTaskId <= 0)) {
      toast.error("任务 ID 无效");
      return;
    }
    setImporting(true);
    setImportResult(null);
    try {
      const result = await http<ImportResult>(
        `/device-assessment/campaigns/${encodeURIComponent(campaignId)}/import-findings`,
        {
          method: "POST",
          body: JSON.stringify({
            task_id: parsedTaskId,
            update_status: updateStatus,
          }),
        },
      );
      setImportResult(result);
      toast.success(
        `已导入 EASec 原生发现：新增 ${result.created} / 更新 ${result.updated} / 跳过 ${result.skipped}`,
      );
      await onChanged();
    } catch (err) {
      toast.error(`导入失败：${String(err)}`);
    } finally {
      setImporting(false);
    }
  };

  const reportHref = campaignId
    ? `/api/device-assessment/campaigns/${encodeURIComponent(campaignId)}/report/report.html`
    : "#";

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent className="w-full sm:max-w-5xl">
        <SheetHeader className="border-b">
          <SheetTitle className="flex flex-wrap items-center gap-2 pr-8">
            <BugIcon className="size-4 text-muted-foreground" />
            {campaign?.id || campaignId || "评估任务"}
            {campaign ? <StatusBadge status={campaign.status} /> : null}
            {campaign ? <SafetyBadge safety={campaign.safety} /> : null}
          </SheetTitle>
          <SheetDescription className="flex flex-wrap items-center gap-2">
            <span>{campaign?.profile || "—"}</span>
            <Badge variant="outline" className="font-mono text-[10px]">
              {campaign?.mode || "—"}
            </Badge>
            <Badge variant="outline" className="font-mono text-[10px]">
              {campaign?.target || "—"}
            </Badge>
            <span>· {fmtTime(campaign?.started_at)}</span>
          </SheetDescription>
        </SheetHeader>

        <div className="flex-1 overflow-y-auto px-4 pb-6">
          {loading ? (
            <div className="flex items-center gap-2 py-10 text-sm text-muted-foreground">
              <Spinner />
              加载任务…
            </div>
          ) : error ? (
            <div className="rounded-lg border border-red-500/30 bg-red-500/5 p-3 text-sm text-red-300">{error}</div>
          ) : campaign ? (
            <div className="flex flex-col gap-4 pt-3">
              <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
                {[
                  ["发现", campaign.findings ?? findings.length],
                  ["已验证", campaign.verified ?? findings.filter((item) => item.status === "verified").length],
                  ["覆盖率", `${coveragePercent(campaign.coverage_done, campaign.coverage_total)}%`],
                  ["检测包", campaign.coverage_total ? `${campaign.coverage_total} checks` : "—"],
                ].map(([label, value]) => (
                  <div key={String(label)} className="rounded-lg border bg-muted/20 p-2">
                    <div className="text-[10px] text-muted-foreground">{label}</div>
                    <div className="mt-0.5 text-lg font-semibold">{value}</div>
                  </div>
                ))}
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <Button size="sm" variant="outline" onClick={() => void load()}>
                  <RefreshCwIcon className="size-3.5" />
                  刷新
                </Button>
                <Button size="sm" variant="outline" asChild>
                  <a href={reportHref} target="_blank" rel="noreferrer">
                    <FileTextIcon className="size-3.5" />
                    打开 HTML 报告
                  </a>
                </Button>
                <Button size="sm" variant="outline" onClick={() => void rebuildReport()} disabled={rebuilding}>
                  {rebuilding ? <Loader2Icon className="size-3.5 animate-spin" /> : <RefreshCwIcon className="size-3.5" />}
                  重建报告
                </Button>
                <Button size="sm" onClick={() => void openImport()}>
                  <BugIcon className="size-3.5" />
                  导入 EASec 发现
                </Button>
                <Button size="sm" variant="outline" onClick={() => void exportArtex()} disabled={exporting}>
                  {exporting ? <Loader2Icon className="size-3.5 animate-spin" /> : <ArrowUpRightIcon className="size-3.5" />}
                  导出文件
                </Button>
                {campaign.report_ready ? (
                  <Badge variant="outline" className="border-emerald-500/30 bg-emerald-500/10 text-emerald-300">
                    report ready
                  </Badge>
                ) : null}
              </div>

              <Tabs value={tab} onValueChange={setTab}>
                <TabsList variant="line" className="w-full justify-start overflow-x-auto">
                  <TabsTrigger value="findings">发现 ({findings.length})</TabsTrigger>
                  <TabsTrigger value="coverage">覆盖 ({coverage.length})</TabsTrigger>
                  <TabsTrigger value="poc">PoC ({findings.filter((item) => item.poc_template).length})</TabsTrigger>
                  <TabsTrigger value="report">报告</TabsTrigger>
                </TabsList>

                <TabsContent value="findings" className="pt-3">
                  <div className="flex flex-col gap-2">
                    {findings.length === 0 ? (
                      <p className="text-xs text-muted-foreground">没有发现。</p>
                    ) : (
                      findings.map((finding) => <FindingCard key={finding.id} finding={finding} />)
                    )}
                  </div>
                </TabsContent>

                <TabsContent value="coverage" className="pt-3">
                  <div className="overflow-x-auto rounded-lg border">
                    <Table>
                      <TableHeader>
                        <TableRow>
                          <TableHead>检测项</TableHead>
                          <TableHead>适配器</TableHead>
                          <TableHead>安全</TableHead>
                          <TableHead>结果</TableHead>
                          <TableHead>发现</TableHead>
                          <TableHead>耗时</TableHead>
                          <TableHead>原因</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {coverage.length === 0 ? (
                          <TableRow>
                            <TableCell colSpan={7} className="py-8 text-center text-xs text-muted-foreground">
                              没有覆盖记录。
                            </TableCell>
                          </TableRow>
                        ) : (
                          coverage.map((item) => (
                            <TableRow key={item.check_id}>
                              <TableCell>
                                <div className="font-mono text-[11px]">{item.check_id}</div>
                                <div className="text-xs">{item.title}</div>
                              </TableCell>
                              <TableCell className="font-mono text-[11px]">{item.adapter || "—"}</TableCell>
                              <TableCell>
                                <SafetyBadge safety={item.safety} />
                              </TableCell>
                              <TableCell>
                                <OutcomeBadge outcome={item.outcome} />
                              </TableCell>
                              <TableCell className="text-xs">{item.findings ?? 0}</TableCell>
                              <TableCell className="text-[11px] text-muted-foreground">
                                {item.duration_ms != null ? `${item.duration_ms} ms` : "—"}
                              </TableCell>
                              <TableCell className="max-w-64 text-[11px] text-muted-foreground">
                                {item.reason || "—"}
                              </TableCell>
                            </TableRow>
                          ))
                        )}
                      </TableBody>
                    </Table>
                  </div>
                </TabsContent>

                <TabsContent value="poc" className="pt-3">
                  <PocPanel campaign={campaign} findings={findings} onChanged={onChanged} />
                </TabsContent>

                <TabsContent value="report" className="pt-3">
                  <Card>
                    <CardHeader>
                      <CardTitle className="text-sm">报告产物</CardTitle>
                      <CardDescription>报告包含发现、证据清单、覆盖记录与复现命令；凭据自动脱敏</CardDescription>
                    </CardHeader>
                    <CardContent className="space-y-3 text-xs">
                      <div className="grid gap-2 sm:grid-cols-2">
                        <div className="rounded-lg border p-2">
                          <div className="text-muted-foreground">run_dir</div>
                          <div className="mt-1 break-all font-mono text-[11px]">{campaign.run_dir || "—"}</div>
                        </div>
                        <div className="rounded-lg border p-2">
                          <div className="text-muted-foreground">report_html</div>
                          <div className="mt-1 break-all font-mono text-[11px]">{campaign.report_html || "—"}</div>
                        </div>
                      </div>
                      <div className="flex flex-wrap gap-2">
                        <Button size="sm" asChild>
                          <a href={reportHref} target="_blank" rel="noreferrer">
                            <FileTextIcon className="size-4" />
                            打开 HTML
                          </a>
                        </Button>
                        <Button size="sm" variant="outline" onClick={() => void rebuildReport()} disabled={rebuilding}>
                          <RefreshCwIcon className="size-4" />
                          重建
                        </Button>
                      </div>
                    </CardContent>
                  </Card>
                </TabsContent>
              </Tabs>
            </div>
          ) : null}
        </div>

        <Dialog open={importOpen} onOpenChange={setImportOpen}>
          <DialogContent className="sm:max-w-lg">
            <DialogHeader>
              <DialogTitle>导入 EASec 原生发现</DialogTitle>
              <DialogDescription>
                把 EASec Campaign 的 findings 写入平台 findings 表；重复导入会按
                <span className="mx-1 font-mono text-[11px]">easec:campaign:finding</span>
                标记更新同一行，不会重复创建。
              </DialogDescription>
            </DialogHeader>
            <div className="space-y-4">
              <div className="space-y-1.5">
                <Label>关联任务</Label>
                <NativeSelect
                  value={taskId}
                  onChange={(event) => setTaskId(event.target.value)}
                  disabled={loadingTasks || importing}
                >
                  <option value="">不关联（独立发现）</option>
                  {tasks.map((task) => (
                    <option key={task.id} value={task.id}>
                      #{task.id} {task.name || task.description || "未命名任务"} ({task.status || "?"})
                    </option>
                  ))}
                </NativeSelect>
                <p className="text-xs text-muted-foreground">
                  关联后，任务详情“设备评估”标签只显示该任务关联的 Campaign；也可稍后在任务页关联。
                </p>
              </div>

              <label className="flex items-center justify-between rounded-lg border p-3 text-sm">
                <span>
                  覆盖已有处置状态
                  <span className="mt-0.5 block text-xs font-normal text-muted-foreground">
                    默认保留人工设置的 fixed / ignored / risk_accepted
                  </span>
                </span>
                <Switch checked={updateStatus} onCheckedChange={setUpdateStatus} disabled={importing} />
              </label>

              {importResult ? (
                <div className="rounded-lg border border-emerald-500/30 bg-emerald-500/5 p-3 text-xs">
                  <div className="font-medium text-emerald-300">
                    新增 {importResult.created} · 更新 {importResult.updated} · 跳过{" "}
                    {importResult.skipped}
                  </div>
                  {importResult.errors?.length ? (
                    <div className="mt-1 space-y-1 text-red-300">
                      {importResult.errors.map((message) => (
                        <div key={message}>{message}</div>
                      ))}
                    </div>
                  ) : null}
                  <a
                    className="mt-2 inline-flex items-center gap-1 text-blue-400 hover:underline"
                    href="/function/findings"
                    target="_blank"
                    rel="noreferrer"
                  >
                    打开 EASec 发现
                    <ArrowUpRightIcon className="size-3" />
                  </a>
                </div>
              ) : null}
            </div>
            <DialogFooter>
              <Button variant="outline" onClick={() => setImportOpen(false)} disabled={importing}>
                关闭
              </Button>
              <Button onClick={() => void importFindings()} disabled={importing}>
                {importing ? (
                  <Loader2Icon className="size-4 animate-spin" />
                ) : (
                  <BugIcon className="size-4" />
                )}
                {importing ? "导入中…" : "导入"}
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>
      </SheetContent>
    </Sheet>
  );
}

export function CampaignsTab({
  campaigns,
  loading,
  onOpen,
  onGoLive,
  onRefresh,
}: {
  campaigns: Campaign[];
  loading: boolean;
  onOpen: (campaign: Campaign) => void;
  onGoLive: () => void;
  onRefresh: () => Promise<void> | void;
}) {
  const [search, setSearch] = React.useState("");
  const [status, setStatus] = React.useState("all");
  const [severity, setSeverity] = React.useState("all");

  const filtered = campaigns.filter((campaign) => {
    if (status !== "all" && campaign.status !== status) return false;
    if (severity !== "all" && !((campaign.severity?.[severity] ?? 0) > 0)) return false;
    const q = search.trim().toLowerCase();
    if (!q) return true;
    return [campaign.id, campaign.profile, campaign.target, campaign.profile_id]
      .filter(Boolean)
      .some((value) => String(value).toLowerCase().includes(q));
  });

  const statuses = Array.from(new Set(campaigns.map((item) => item.status).filter(Boolean))) as string[];

  return (
    <div className="flex flex-col gap-4">
      <Card>
        <CardHeader>
          <SectionHeading
            title={
              <>
                <ShieldAlertIcon className="size-4 text-muted-foreground" />
                任务与发现
              </>
            }
            description="每次 Campaign 的发现、覆盖、PoC 与报告；点击行打开详情"
            actions={
              <div className="flex flex-wrap items-center gap-2">
                <div className="relative">
                  <SearchIcon className="absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-muted-foreground" />
                  <Input
                    value={search}
                    onChange={(event) => setSearch(event.target.value)}
                    placeholder="搜索任务/目标"
                    className="h-8 w-44 pl-7 text-xs"
                  />
                </div>
                <NativeSelect
                  value={status}
                  onChange={(event) => setStatus(event.target.value)}
                  className="h-8 w-28 text-xs"
                >
                  <option value="all">全部状态</option>
                  {statuses.map((value) => (
                    <option key={value} value={value}>
                      {value}
                    </option>
                  ))}
                </NativeSelect>
                <NativeSelect
                  value={severity}
                  onChange={(event) => setSeverity(event.target.value)}
                  className="h-8 w-28 text-xs"
                >
                  <option value="all">全部等级</option>
                  <option value="critical">critical</option>
                  <option value="high">high</option>
                  <option value="medium">medium</option>
                  <option value="low">low</option>
                </NativeSelect>
                <Button size="sm" variant="outline" onClick={() => void onRefresh()} disabled={loading}>
                  <RefreshCwIcon className="size-4" />
                </Button>
                <Button size="sm" onClick={onGoLive}>
                  <PlayIcon className="size-4" />
                  新建
                </Button>
              </div>
            }
          />
        </CardHeader>
        <CardContent>
          <div className="overflow-x-auto rounded-lg border">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>任务</TableHead>
                  <TableHead>设备</TableHead>
                  <TableHead>状态</TableHead>
                  <TableHead>发现</TableHead>
                  <TableHead>覆盖</TableHead>
                  <TableHead>报告</TableHead>
                  <TableHead />
                </TableRow>
              </TableHeader>
              <TableBody>
                {filtered.length === 0 ? (
                  <TableRow>
                    <TableCell colSpan={7} className="py-10 text-center text-sm text-muted-foreground">
                      没有匹配的任务。
                    </TableCell>
                  </TableRow>
                ) : (
                  filtered.map((campaign) => (
                    <TableRow
                      key={campaign.id}
                      className="cursor-pointer"
                      onClick={() => onOpen(campaign)}
                    >
                      <TableCell>
                        <div className="font-mono text-xs">{campaign.id}</div>
                        <div className="text-[11px] text-muted-foreground">{fmtTime(campaign.started_at)}</div>
                      </TableCell>
                      <TableCell>
                        <div className="text-xs">{campaign.profile || "—"}</div>
                        <div className="font-mono text-[11px] text-muted-foreground">
                          {campaign.mode || "—"} · {campaign.target || "—"}
                        </div>
                      </TableCell>
                      <TableCell>
                        <div className="flex flex-wrap gap-1">
                          <StatusBadge status={campaign.status} />
                          <SafetyBadge safety={campaign.safety} />
                        </div>
                      </TableCell>
                      <TableCell>
                        <div className="flex items-center gap-1.5 text-sm">
                          {campaign.findings || 0}
                          <span className="text-xs text-muted-foreground">
                            / {campaign.verified || 0} verified
                          </span>
                        </div>
                        <div className="mt-1 flex flex-wrap gap-1">
                          {Object.entries(campaign.severity || {}).map(([key, value]) => (
                            <SeverityBadge key={key} severity={key} />
                          ))}
                        </div>
                      </TableCell>
                      <TableCell>
                        <div className="w-24">
                          <Progress
                            value={coveragePercent(campaign.coverage_done, campaign.coverage_total)}
                            className="h-1.5"
                          />
                          <div className="mt-1 text-[10px] text-muted-foreground">
                            {campaign.coverage_done || 0}/{campaign.coverage_total || 0}
                          </div>
                        </div>
                      </TableCell>
                      <TableCell>
                        {campaign.report_ready ? (
                          <a
                            className="inline-flex items-center gap-1 text-xs text-blue-400 hover:underline"
                            href={`/api/device-assessment/campaigns/${encodeURIComponent(campaign.id)}/report/report.html`}
                            target="_blank"
                            rel="noreferrer"
                            onClick={(event) => event.stopPropagation()}
                          >
                            HTML
                            <ArrowUpRightIcon className="size-3" />
                          </a>
                        ) : (
                          <span className="text-xs text-muted-foreground">—</span>
                        )}
                      </TableCell>
                      <TableCell className="text-right">
                        <Button size="sm" variant="ghost" onClick={() => onOpen(campaign)}>
                          详情
                          <ChevronRightIcon className="size-3.5" />
                        </Button>
                      </TableCell>
                    </TableRow>
                  ))
                )}
              </TableBody>
            </Table>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}

export { CampaignDetailSheet };
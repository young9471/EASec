"use client";

import * as React from "react";

import {
  ActivityIcon,
  ArrowUpRightIcon,
  BotIcon,
  PlayIcon,
  ShieldCheckIcon,
  SmartphoneIcon,
  UploadIcon,
} from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Progress } from "@/components/ui/progress";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";

import type { AnalysisSummary, Campaign, EasecHealth, Overview } from "./types";
import {
  coveragePercent,
  fmtTime,
  SectionHeading,
  SeverityBadge,
  StatCard,
  StatusBadge,
} from "./shared";

export function OverviewTab({
  health,
  overview,
  campaigns,
  analyses,
  onOpenCampaign,
  onGoTab,
  onQuickMock,
  starting,
}: {
  health: EasecHealth | null;
  overview: Overview | null;
  campaigns: Campaign[];
  analyses: AnalysisSummary[];
  onOpenCampaign: (campaign: Campaign) => void;
  onGoTab: (tab: string) => void;
  onQuickMock: () => void;
  starting: boolean;
}) {
  const totalFindings = overview?.findings ?? campaigns.reduce((sum, item) => sum + (item.findings || 0), 0);
  const totalVerified = overview?.verified ?? campaigns.reduce((sum, item) => sum + (item.verified || 0), 0);
  const liveCampaigns = campaigns.filter((item) => item.mode === "live");
  const latestLive = liveCampaigns[0];
  const severity = overview?.severity || {};
  const recent = (overview?.recent?.length ? overview.recent : campaigns).slice(0, 6);

  return (
    <div className="flex flex-col gap-4">
      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <StatCard
          label="EASec 评估面"
          value={health?.reachable ? "在线" : "离线"}
          accent={
            health?.reachable ? (
              <Badge variant="outline" className="border-emerald-500/30 bg-emerald-500/10 text-emerald-300">
                {health.upstream?.version || "ok"}
              </Badge>
            ) : null
          }
          hint={health?.base_url || health?.error || "EASEC_BASE_URL 未配置"}
        />
        <StatCard
          label="评估任务"
          value={overview?.campaigns ?? campaigns.length}
          hint={`${liveCampaigns.length} 个实机任务 · ${overview?.packs ?? "—"} 个检测包`}
        />
        <StatCard
          label="发现 / 已验证"
          value={
            <span className="flex items-baseline gap-2">
              {totalFindings}
              <span className="text-sm font-normal text-muted-foreground">/ {totalVerified}</span>
            </span>
          }
          hint={
            <span className="flex flex-wrap gap-1">
              {Object.entries(severity).map(([key, value]) => (
                <React.Fragment key={key}>
                  <SeverityBadge severity={key} />
                  <span className="mr-1">{value}</span>
                </React.Fragment>
              ))}
            </span>
          }
        />
        <StatCard
          label="APP 逆向"
          value={overview?.apps ?? analyses.length}
          hint={`${analyses.filter((item) => (item.frameworks || []).includes("uniapp")).length} 个 UniApp / ${analyses.filter((item) => (item.secrets || 0) > 0).length} 个含凭据线索`}
        />
      </div>

      <div className="grid gap-4 xl:grid-cols-[1.4fr_1fr]">
        <Card>
          <CardHeader>
            <SectionHeading
              title={
                <>
                  <ActivityIcon className="size-4 text-muted-foreground" />
                  最近评估
                </>
              }
              description="点击任意任务打开 EASec 内的发现、覆盖、PoC 与报告"
              actions={<Badge variant="outline">{campaigns.length}</Badge>}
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
                    <TableHead>结果</TableHead>
                    <TableHead>覆盖</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {recent.length === 0 ? (
                    <TableRow>
                      <TableCell colSpan={5} className="py-10 text-center text-sm text-muted-foreground">
                        还没有评估任务。先上传 APP，或启动一次 Mock 演示。
                      </TableCell>
                    </TableRow>
                  ) : (
                    recent.map((campaign) => (
                      <TableRow
                        key={campaign.id}
                        className="cursor-pointer"
                        onClick={() => onOpenCampaign(campaign)}
                      >
                        <TableCell>
                          <div className="font-mono text-xs">{campaign.id}</div>
                          <div className="text-xs text-muted-foreground">{fmtTime(campaign.started_at)}</div>
                        </TableCell>
                        <TableCell>
                          <div className="text-xs">{campaign.profile || "—"}</div>
                          <div className="font-mono text-[11px] text-muted-foreground">
                            {campaign.mode || "—"} · {campaign.target || "—"}
                          </div>
                        </TableCell>
                        <TableCell>
                          <StatusBadge status={campaign.status} />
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
                      </TableRow>
                    ))
                  )}
                </TableBody>
              </Table>
            </div>
          </CardContent>
        </Card>

        <div className="flex flex-col gap-4">
          <Card>
            <CardHeader>
              <CardTitle className="text-base">开始评估</CardTitle>
              <CardDescription>APP 逆向、Mock 演示、实机只读评估都在 EASec 内完成</CardDescription>
            </CardHeader>
            <CardContent className="flex flex-col gap-2">
              <Button variant="outline" className="justify-start" onClick={() => onGoTab("apps")}>
                <UploadIcon className="size-4" />
                上传并逆向设备 APP
              </Button>
              <Button variant="outline" className="justify-start" onClick={() => onGoTab("live")}>
                <SmartphoneIcon className="size-4" />
                连接真实设备评估
              </Button>
              <Button variant="outline" className="justify-start" onClick={onQuickMock} disabled={starting}>
                <PlayIcon className="size-4" />
                {starting ? "正在启动…" : "运行 Mock 机器狗演示"}
              </Button>
            </CardContent>
          </Card>

          <Card>
            <CardHeader className="pb-3">
              <CardTitle className="flex items-center gap-2 text-base">
                <ShieldCheckIcon className="size-4 text-emerald-400" />
                安全边界
              </CardTitle>
            </CardHeader>
            <CardContent className="space-y-2 text-xs text-muted-foreground">
              <p>默认只读；运动、急停、OTA 写入、固件刷写等破坏性动作不会自动执行。</p>
              <p>intrusive 检测需要显式勾选并持有书面授权；PoC 在独立进程运行。</p>
              <p>凭据与 Token 在报告中脱敏，浏览器不接触 EASec API Token。</p>
            </CardContent>
          </Card>

          {latestLive ? (
            <Card>
              <CardHeader className="pb-2">
                <CardDescription>最近实机验证</CardDescription>
                <CardTitle className="flex items-center gap-2 text-base">
                  <BotIcon className="size-4 text-orange-300" />
                  {latestLive.profile || latestLive.id}
                </CardTitle>
              </CardHeader>
              <CardContent className="space-y-2 text-xs">
                <div className="flex flex-wrap items-center gap-2">
                  <StatusBadge status={latestLive.status} />
                  <Badge variant="outline" className="font-mono">
                    {latestLive.target || "—"}
                  </Badge>
                  <Badge variant="outline" className="font-mono">
                    {latestLive.safety || "—"}
                  </Badge>
                </div>
                <p className="text-muted-foreground">
                  {latestLive.findings || 0} 个发现 / {latestLive.verified || 0} 个已验证 ·{" "}
                  {fmtTime(latestLive.finished_at || latestLive.started_at)}
                </p>
                <Button size="sm" variant="outline" onClick={() => onOpenCampaign(latestLive)}>
                  查看实机结果
                  <ArrowUpRightIcon className="size-3.5" />
                </Button>
              </CardContent>
            </Card>
          ) : null}
        </div>
      </div>
    </div>
  );
}
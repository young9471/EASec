"use client";

import * as React from "react";

import Link from "next/link";

import { ArrowUpRightIcon, LinkIcon, Loader2Icon, SmartphoneIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { http } from "@/lib/api";

interface DeviceCampaign {
  id: string;
  profile?: string;
  target?: string;
  mode?: string;
  status?: string;
  findings?: number;
  verified?: number;
  severity?: Record<string, number>;
  report_ready?: boolean;
  linked?: boolean;
}

export function DeviceTab({ taskId }: { taskId: string }) {
  const [campaigns, setCampaigns] = React.useState<DeviceCampaign[]>([]);
  const [loading, setLoading] = React.useState(false);
  const [linkingId, setLinkingId] = React.useState<string | null>(null);

  const load = React.useCallback(async () => {
    setLoading(true);
    try {
      const [allRows, linkedPayload] = await Promise.all([
        http<DeviceCampaign[]>("/device-assessment/campaigns").catch(() => []),
        http<{ campaigns?: DeviceCampaign[] }>(
          `/device-assessment/tasks/${encodeURIComponent(taskId)}/campaigns`,
        ).catch(() => ({ campaigns: [] })),
      ]);
      const merged = new Map<string, DeviceCampaign>();
      for (const campaign of Array.isArray(allRows) ? allRows : []) {
        merged.set(campaign.id, campaign);
      }
      for (const campaign of linkedPayload.campaigns || []) {
        const existing = merged.get(campaign.id);
        merged.set(campaign.id, { ...(existing || campaign), ...campaign, linked: true });
      }
      setCampaigns(Array.from(merged.values()));
    } catch {
      setCampaigns([]);
    } finally {
      setLoading(false);
    }
  }, [taskId]);

  const linkCampaign = async (campaign: DeviceCampaign) => {
    const numericTaskID = Number(taskId);
    if (!Number.isInteger(numericTaskID) || numericTaskID <= 0) {
      toast.error("任务 ID 无效");
      return;
    }
    setLinkingId(campaign.id);
    try {
      const result = await http<{ created: number; updated: number; skipped: number }>(
        `/device-assessment/campaigns/${encodeURIComponent(campaign.id)}/import-findings`,
        {
          method: "POST",
          body: JSON.stringify({ task_id: numericTaskID, update_status: false }),
        },
      );
      toast.success(
        `已关联 ${campaign.id}：新增 ${result.created} / 更新 ${result.updated} / 跳过 ${result.skipped}`,
      );
      await load();
    } catch (error) {
      toast.error(`关联失败：${String(error)}`);
    } finally {
      setLinkingId(null);
    }
  };

  React.useEffect(() => {
    void load();
  }, [load]);

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader className="flex-row items-start justify-between gap-3">
          <div>
            <CardTitle className="flex items-center gap-2 text-base">
              <SmartphoneIcon className="size-4 text-muted-foreground" />
              设备评估
            </CardTitle>
            <CardDescription>
              EASec 设备/APP 评估结果。当前任务 {taskId}；点“关联本任务”会把该 Campaign 的
              findings 导入平台原生发现并绑定到本任务；完整工作台在侧边栏“设备评估”。
            </CardDescription>
          </div>
          <div className="flex flex-wrap justify-end gap-2">
            <Button variant="outline" size="sm" onClick={() => void load()} disabled={loading}>
              刷新
            </Button>
            <Button variant="outline" size="sm" asChild>
              <Link href={`/function/app-reverse?task=${encodeURIComponent(taskId)}`}>
                APP 逆向
              </Link>
            </Button>
            <Button variant="outline" size="sm" asChild>
              <Link href={`/function/live-device?task=${encodeURIComponent(taskId)}`}>
                实机验证
              </Link>
            </Button>
            <Button size="sm" asChild>
              <Link href={`/function/device-assessment?task=${encodeURIComponent(taskId)}`}>
                评估总览
                <ArrowUpRightIcon className="size-4" />
              </Link>
            </Button>
          </div>
        </CardHeader>
        <CardContent>
          <div className="overflow-x-auto rounded-lg border">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Campaign</TableHead>
                  <TableHead>目标</TableHead>
                  <TableHead>模式</TableHead>
                  <TableHead>状态</TableHead>
                  <TableHead>发现</TableHead>
                  <TableHead>关联</TableHead>
                  <TableHead>报告</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {campaigns.length === 0 ? (
                  <TableRow>
                    <TableCell colSpan={7} className="py-8 text-center text-sm text-muted-foreground">
                      还没有设备评估。打开工作台启动 Mock 或实机评估。
                    </TableCell>
                  </TableRow>
                ) : (
                  campaigns.map((campaign) => (
                    <TableRow key={campaign.id}>
                      <TableCell>
                        <div className="font-mono text-xs">{campaign.id}</div>
                        <div className="text-xs text-muted-foreground">{campaign.profile || "—"}</div>
                      </TableCell>
                      <TableCell className="font-mono text-xs">{campaign.target || "—"}</TableCell>
                      <TableCell className="text-xs">{campaign.mode || "—"}</TableCell>
                      <TableCell>
                        <Badge variant="outline">{campaign.status || "unknown"}</Badge>
                      </TableCell>
                      <TableCell className="text-xs">
                        {campaign.findings || 0} / {campaign.verified || 0} verified
                      </TableCell>
                      <TableCell>
                        {campaign.linked ? (
                          <Badge variant="outline" className="border-emerald-500/30 bg-emerald-500/10 text-emerald-300">
                            已关联
                          </Badge>
                        ) : (
                          <Button
                            size="sm"
                            variant="outline"
                            disabled={linkingId === campaign.id}
                            onClick={() => void linkCampaign(campaign)}
                          >
                            {linkingId === campaign.id ? (
                              <Loader2Icon className="size-3.5 animate-spin" />
                            ) : (
                              <LinkIcon className="size-3.5" />
                            )}
                            关联本任务
                          </Button>
                        )}
                      </TableCell>
                      <TableCell>
                        {campaign.report_ready ? (
                          <a
                            className="text-xs text-blue-400 hover:underline"
                            href={`/api/device-assessment/campaigns/${encodeURIComponent(campaign.id)}/report/report.html`}
                            target="_blank"
                            rel="noreferrer"
                          >
                            打开
                          </a>
                        ) : (
                          <span className="text-xs text-muted-foreground">—</span>
                        )}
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
"use client";

import * as React from "react";

import {
  BookOpenIcon,
  CpuIcon,
  ListChecksIcon,
  ShieldCheckIcon,
  SmartphoneIcon,
} from "lucide-react";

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

import type { EasecHealth, Pack, ProfileSummary } from "./types";
import { SectionHeading, SeverityBadge } from "./shared";

function countSeverity(pack: Pack, severity: string) {
  return (pack.checks || []).filter((check) => check.severity === severity).length;
}

export function KnowledgeTab({
  health,
  packs,
  profiles,
  onUseProfile,
}: {
  health: EasecHealth | null;
  packs: Pack[];
  profiles: ProfileSummary[];
  onUseProfile: (profilePath: string) => void;
}) {
  return (
    <div className="flex flex-col gap-4">
      <div className="grid gap-3 sm:grid-cols-3">
        <Card>
          <CardHeader className="pb-2">
            <CardDescription>EASec</CardDescription>
            <CardTitle className="flex items-center gap-2 text-lg">
              {health?.upstream?.name || "EASec"}
              <Badge variant="outline" className="text-[10px]">
                {health?.upstream?.version || "—"}
              </Badge>
            </CardTitle>
          </CardHeader>
          <CardContent className="text-xs text-muted-foreground">
            {health?.reachable ? "评估服务在线" : "评估服务不可达"} · {health?.base_url || "—"}
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardDescription>检测包</CardDescription>
            <CardTitle className="text-2xl">{packs.length}</CardTitle>
          </CardHeader>
          <CardContent className="text-xs text-muted-foreground">
            {packs.reduce((sum, pack) => sum + (pack.checks?.length || 0), 0)} 个检测项，只读/可逆/侵入分级
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardDescription>设备模板</CardDescription>
            <CardTitle className="text-2xl">{profiles.length}</CardTitle>
          </CardHeader>
          <CardContent className="text-xs text-muted-foreground">机器狗 / UGV / 人形 / 机械臂 / T-Box</CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader>
          <SectionHeading
            title={
              <>
                <ListChecksIcon className="size-4 text-muted-foreground" />
                检测知识库
              </>
            }
            description="检测项来自 YAML，可按设备类型和安全等级过滤；intrusive 检测项需显式授权"
            actions={<Badge variant="outline">{packs.length} packs</Badge>}
          />
        </CardHeader>
        <CardContent className="grid gap-3 lg:grid-cols-2">
          {packs.map((pack) => (
            <Card key={pack.id} className="border-border/70">
              <CardHeader className="pb-2">
                <div className="flex flex-wrap items-center gap-2">
                  <CardTitle className="text-sm">{pack.name}</CardTitle>
                  <Badge variant="outline" className="font-mono text-[10px]">
                    {pack.id}
                  </Badge>
                  <Badge variant="outline" className="text-[10px]">
                    {pack.checks?.length || 0} checks
                  </Badge>
                </div>
                <CardDescription className="line-clamp-2 text-xs">{pack.description || "—"}</CardDescription>
              </CardHeader>
              <CardContent className="space-y-2">
                <div className="flex flex-wrap gap-1">
                  {["critical", "high", "medium", "low"]
                    .map((severity) => [severity, countSeverity(pack, severity)] as const)
                    .filter(([, count]) => count > 0)
                    .map(([severity, count]) => (
                      <span key={severity} className="inline-flex items-center gap-1">
                        <SeverityBadge severity={severity} />
                        <span className="text-[10px] text-muted-foreground">{count}</span>
                      </span>
                    ))}
                </div>
                <details className="rounded-md border bg-muted/20 p-2">
                  <summary className="cursor-pointer text-[11px] text-muted-foreground">
                    查看检测项 ({pack.checks?.length || 0})
                  </summary>
                  <div className="mt-2 space-y-1">
                    {(pack.checks || []).map((check) => (
                      <div key={check.id} className="flex items-start gap-2 rounded border p-1.5 text-[11px]">
                        <SeverityBadge severity={check.severity} />
                        <div className="min-w-0">
                          <div className="font-mono">{check.id}</div>
                          <div className="text-muted-foreground">{check.title}</div>
                        </div>
                        <Badge variant="outline" className="ml-auto shrink-0 text-[9px]">
                          {check.safety}
                        </Badge>
                      </div>
                    ))}
                  </div>
                </details>
              </CardContent>
            </Card>
          ))}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <SectionHeading
            title={
              <>
                <SmartphoneIcon className="size-4 text-muted-foreground" />
                设备 Profile
              </>
            }
            description="内置模板可作为实机评估起点；上传 APK 会自动生成新的 DeviceProfile"
            actions={<Badge variant="outline">{profiles.length}</Badge>}
          />
        </CardHeader>
        <CardContent>
          <div className="overflow-x-auto rounded-lg border">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>名称</TableHead>
                  <TableHead>类别</TableHead>
                  <TableHead>厂商</TableHead>
                  <TableHead>端点</TableHead>
                  <TableHead>路径</TableHead>
                  <TableHead className="text-right">操作</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {profiles.map((profile) => (
                  <TableRow key={profile.path}>
                    <TableCell>
                      <div className="text-xs font-medium">{profile.name || profile.id || "—"}</div>
                      <div className="font-mono text-[10px] text-muted-foreground">{profile.id}</div>
                    </TableCell>
                    <TableCell>
                      <Badge variant="outline" className="text-[10px]">
                        {profile.category || "—"}
                      </Badge>
                    </TableCell>
                    <TableCell className="text-xs">{profile.vendor || "—"}</TableCell>
                    <TableCell className="text-xs">{profile.endpoints ?? "—"}</TableCell>
                    <TableCell className="max-w-72 truncate font-mono text-[10px] text-muted-foreground" title={profile.path}>
                      {profile.path}
                    </TableCell>
                    <TableCell className="text-right">
                      <Button size="sm" variant="outline" onClick={() => onUseProfile(profile.path)}>
                        用于评估
                      </Button>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <ShieldCheckIcon className="size-4 text-emerald-400" />
            安全与合规
          </CardTitle>
        </CardHeader>
        <CardContent className="grid gap-3 text-xs text-muted-foreground sm:grid-cols-2">
          <div className="rounded-lg border p-3">
            <div className="mb-1 flex items-center gap-2 font-medium text-foreground">
              <CpuIcon className="size-3.5" />
              自动执行边界
            </div>
            <p>只读 → 可逆 → 侵入分级；运动、急停、动作 ID、OTA 写入、固件刷写、电机/CAN 写入永不自动执行。</p>
          </div>
          <div className="rounded-lg border p-3">
            <div className="mb-1 flex items-center gap-2 font-medium text-foreground">
              <BookOpenIcon className="size-3.5" />
              授权与脱敏
            </div>
            <p>目标必须在 ScopeGuard 范围；intrusive 需书面授权；报告对 Token、SN、UID 等敏感字段脱敏。</p>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
"use client";

import * as React from "react";

import {
  ArrowUpRightIcon,
  BugIcon,
  ChevronRightIcon,
  FolderSearchIcon,
  Loader2Icon,
  RadioIcon,
  SearchIcon,
  SmartphoneIcon,
  UploadIcon,
  WifiIcon,
  ZapIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Spinner } from "@/components/ui/spinner";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { http } from "@/lib/api";

import { PipelineDialog } from "./pipeline-dialog";
import { auth } from "@/lib/auth";

import type {
  AnalysisDetail,
  AnalysisObservation,
  AnalysisSummary,
  Endpoint,
  EvidenceRef,
} from "./types";
import {
  fmtBytes,
  fmtTime,
  JsonBlock,
  SectionHeading,
  SeverityBadge,
} from "./shared";

function protocolLabel(name: string) {
  const labels: Record<string, string> = {
    ble: "BLE 配网",
    mqtt: "MQTT",
    dds: "DDS/ROS2",
    app: "APP",
    cloud: "云端",
  };
  return labels[name] || name;
}

function EndpointTable({ endpoints }: { endpoints?: Endpoint[] }) {
  if (!endpoints?.length) {
    return <p className="text-xs text-muted-foreground">没有提取到端点。</p>;
  }
  return (
    <div className="overflow-x-auto rounded-lg border">
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>名称</TableHead>
            <TableHead>协议</TableHead>
            <TableHead>地址</TableHead>
            <TableHead>路径</TableHead>
            <TableHead>说明</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {endpoints.map((endpoint, index) => (
            <TableRow key={`${endpoint.name}-${index}`}>
              <TableCell className="text-xs">{endpoint.name || "—"}</TableCell>
              <TableCell>
                <Badge variant="outline" className="font-mono text-[10px]">
                  {endpoint.protocol || "—"}
                </Badge>
              </TableCell>
              <TableCell className="font-mono text-[11px]">
                {endpoint.host ? `${endpoint.host}:` : ""}
                {endpoint.port ?? "—"}
              </TableCell>
              <TableCell className="max-w-52 truncate font-mono text-[11px]" title={endpoint.path}>
                {endpoint.path || "—"}
              </TableCell>
              <TableCell className="max-w-64 text-xs text-muted-foreground" title={endpoint.note}>
                {endpoint.note || endpoint.source || "—"}
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </div>
  );
}

function ObservationCard({ observation }: { observation: AnalysisObservation }) {
  return (
    <Card className="border-border/70">
      <CardHeader className="gap-2 pb-2">
        <div className="flex flex-wrap items-start justify-between gap-2">
          <div className="flex flex-wrap items-center gap-2">
            <SeverityBadge severity={observation.severity} />
            <span className="font-mono text-[11px] text-muted-foreground">{observation.check_id}</span>
            <CardTitle className="text-sm">{observation.title}</CardTitle>
          </div>
          {observation.confidence ? (
            <Badge variant="outline" className="text-[10px]">
              confidence {observation.confidence}
            </Badge>
          ) : null}
        </div>
        {observation.component ? (
          <CardDescription className="font-mono text-[11px]">{observation.component}</CardDescription>
        ) : null}
      </CardHeader>
      <CardContent className="space-y-2 text-xs">
        {observation.summary ? <p className="text-muted-foreground">{observation.summary}</p> : null}
        {observation.remediation ? (
          <div className="rounded-md border border-emerald-500/20 bg-emerald-500/5 p-2">
            <span className="font-medium text-emerald-300">修复建议：</span>
            <span className="text-muted-foreground">{observation.remediation}</span>
          </div>
        ) : null}
        {observation.details && Object.keys(observation.details).length > 0 ? (
          <details className="rounded-md border bg-muted/20 p-2">
            <summary className="cursor-pointer text-[11px] text-muted-foreground">查看原始证据字段</summary>
            <JsonBlock value={observation.details} className="mt-2 max-h-60" />
          </details>
        ) : null}
        {observation.evidence?.length ? (
          <div className="flex flex-wrap gap-1">
            {observation.evidence.slice(0, 6).map((item: EvidenceRef, index) => (
              <Badge
                key={`${item.id}-${index}`}
                variant="outline"
                className="max-w-full font-mono text-[10px]"
                title={item.path}
              >
                {item.name || item.id || "evidence"}
              </Badge>
            ))}
            {observation.evidence.length > 6 ? (
              <Badge variant="outline" className="text-[10px]">
                +{observation.evidence.length - 6}
              </Badge>
            ) : null}
          </div>
        ) : null}
      </CardContent>
    </Card>
  );
}

function AnalysisDetailSheet({
  analysisId,
  open,
  onOpenChange,
  onUseProfile,
  onPipeline,
}: {
  analysisId: string | null;
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onUseProfile: (profilePath: string, target?: string) => void;
  onPipeline: (analysisId: string) => void;
}) {
  const [detail, setDetail] = React.useState<AnalysisDetail | null>(null);
  const [loading, setLoading] = React.useState(false);
  const [error, setError] = React.useState("");

  React.useEffect(() => {
    if (!open || !analysisId) return;
    let disposed = false;
    setLoading(true);
    setError("");
    setDetail(null);
    http<AnalysisDetail>(`/device-assessment/app/analyses/${encodeURIComponent(analysisId)}`)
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
  }, [analysisId, open]);

  const summary = detail?.summary;
  const profile = detail?.profile;
  const protocols = profile
    ? (["ble", "mqtt", "dds", "app", "cloud"] as const)
        .map((key) => [key, profile[key]] as const)
        .filter(([, value]) => value && Object.keys(value as Record<string, unknown>).length > 0)
    : [];

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent className="w-full sm:max-w-4xl">
        <SheetHeader className="border-b">
          <SheetTitle className="flex flex-wrap items-center gap-2 pr-8">
            <SmartphoneIcon className="size-4 text-muted-foreground" />
            APP 逆向详情
            {summary?.package ? (
              <Badge variant="outline" className="font-mono text-[10px]">
                {summary.package}
              </Badge>
            ) : null}
          </SheetTitle>
          <SheetDescription>
            {analysisId ? `分析 ID: ${analysisId}` : "选择左侧分析"} · AXML / DEX / JS / 组件 / 协议面
          </SheetDescription>
        </SheetHeader>

        <div className="flex-1 overflow-y-auto px-4 pb-6">
          {loading ? (
            <div className="flex items-center gap-2 py-10 text-sm text-muted-foreground">
              <Spinner />
              加载分析详情…
            </div>
          ) : error ? (
            <div className="rounded-lg border border-red-500/30 bg-red-500/5 p-3 text-sm text-red-300">
              {error}
            </div>
          ) : detail && summary ? (
            <div className="flex flex-col gap-4">
              <div className="flex flex-wrap items-center gap-2 pt-3">
                <Button
                  size="sm"
                  disabled={!detail.profile_path}
                  onClick={() => {
                    if (detail.profile_path) {
                      onUseProfile(detail.profile_path, detail.profile?.hosts?.[0]);
                      onOpenChange(false);
                    }
                  }}
                >
                  <ArrowUpRightIcon className="size-4" />
                  用这个 Profile 做评估
                </Button>
                <Button
                  size="sm"
                  variant="secondary"
                  disabled={!analysisId}
                  onClick={() => {
                    if (analysisId) {
                      onPipeline(analysisId);
                      onOpenChange(false);
                    }
                  }}
                >
                  <ZapIcon className="size-4" />
                  一键实机评估
                </Button>
                <Badge variant="outline" className="font-mono text-[10px]">
                  {summary.category || "—"}
                </Badge>
                <Badge variant="outline" className="text-[10px]">
                  {fmtTime(detail.profile?.created_at)}
                </Badge>
              </div>

              <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
                {[
                  ["本地端点", summary.endpoints ?? 0],
                  ["云端端点", summary.cloud_endpoints ?? 0],
                  ["URL", summary.urls ?? 0],
                  ["BLE UUID", summary.ble_uuids ?? 0],
                  ["组件", summary.stats?.exported_components ?? 0],
                  ["DEX 字符串", summary.stats?.dex_strings ?? 0],
                  ["敏感线索", summary.secrets ?? 0],
                  ["文件大小", fmtBytes(summary.size)],
                ].map(([label, value]) => (
                  <div key={String(label)} className="rounded-lg border bg-muted/20 p-2">
                    <div className="text-[10px] text-muted-foreground">{label}</div>
                    <div className="mt-0.5 font-mono text-sm">{value}</div>
                  </div>
                ))}
              </div>

              <Tabs defaultValue="profile">
                <TabsList variant="line" className="w-full justify-start overflow-x-auto">
                  <TabsTrigger value="profile">设备画像</TabsTrigger>
                  <TabsTrigger value="endpoints">端点 ({profile?.endpoints?.length || 0})</TabsTrigger>
                  <TabsTrigger value="protocols">协议面 ({protocols.length})</TabsTrigger>
                  <TabsTrigger value="findings">静态发现 ({detail.observations?.length || 0})</TabsTrigger>
                  <TabsTrigger value="evidence">证据 ({detail.evidence_count || 0})</TabsTrigger>
                </TabsList>

                <TabsContent value="profile" className="pt-3">
                  <Card>
                    <CardContent className="grid gap-3 pt-4 text-xs sm:grid-cols-2">
                      <div>
                        <div className="text-muted-foreground">名称</div>
                        <div className="mt-0.5 font-medium">{profile?.name || "—"}</div>
                      </div>
                      <div>
                        <div className="text-muted-foreground">厂商 / 型号</div>
                        <div className="mt-0.5 font-medium">
                          {profile?.vendor || "—"} / {profile?.model || "—"}
                        </div>
                      </div>
                      <div>
                        <div className="text-muted-foreground">类别</div>
                        <div className="mt-0.5 font-mono">{profile?.category || "—"}</div>
                      </div>
                      <div>
                        <div className="text-muted-foreground">固件</div>
                        <div className="mt-0.5 font-mono">{profile?.firmware || "—"}</div>
                      </div>
                      <div className="sm:col-span-2">
                        <div className="text-muted-foreground">主机</div>
                        <div className="mt-0.5 flex flex-wrap gap-1">
                          {(profile?.hosts || []).map((host) => (
                            <Badge key={host} variant="outline" className="font-mono text-[10px]">
                              {host}
                            </Badge>
                          ))}
                        </div>
                      </div>
                      <div className="sm:col-span-2">
                        <div className="text-muted-foreground">Profile 路径</div>
                        <div className="mt-0.5 break-all font-mono text-[11px]">{detail.profile_path || "—"}</div>
                      </div>
                      {summary.apk ? (
                        <div className="sm:col-span-2">
                          <div className="text-muted-foreground">APK</div>
                          <div className="mt-0.5 break-all font-mono text-[11px]">{summary.apk}</div>
                        </div>
                      ) : null}
                      {summary.sha256 ? (
                        <div className="sm:col-span-2">
                          <div className="text-muted-foreground">SHA-256</div>
                          <div className="mt-0.5 break-all font-mono text-[11px]">{summary.sha256}</div>
                        </div>
                      ) : null}
                      {summary.warnings?.length ? (
                        <div className="sm:col-span-2 rounded-md border border-yellow-500/30 bg-yellow-500/5 p-2 text-yellow-200">
                          {summary.warnings.join(" · ")}
                        </div>
                      ) : null}
                    </CardContent>
                  </Card>
                </TabsContent>

                <TabsContent value="endpoints" className="pt-3">
                  <EndpointTable endpoints={profile?.endpoints} />
                </TabsContent>

                <TabsContent value="protocols" className="pt-3">
                  {protocols.length === 0 ? (
                    <p className="text-xs text-muted-foreground">没有识别到 BLE/MQTT/DDS 等协议面。</p>
                  ) : (
                    <div className="grid gap-3 lg:grid-cols-2">
                      {protocols.map(([key, value]) => (
                        <Card key={key}>
                          <CardHeader className="pb-2">
                            <CardTitle className="flex items-center gap-2 text-sm">
                              {key === "ble" ? <RadioIcon className="size-4" /> : null}
                              {key === "mqtt" ? <WifiIcon className="size-4" /> : null}
                              {key === "dds" ? <FolderSearchIcon className="size-4" /> : null}
                              {protocolLabel(key)}
                            </CardTitle>
                          </CardHeader>
                          <CardContent>
                            <JsonBlock value={value} className="max-h-52" />
                          </CardContent>
                        </Card>
                      ))}
                    </div>
                  )}
                </TabsContent>

                <TabsContent value="findings" className="pt-3">
                  <div className="flex flex-col gap-2">
                    {(detail.observations || []).length === 0 ? (
                      <p className="text-xs text-muted-foreground">没有静态发现。</p>
                    ) : (
                      (detail.observations || []).map((observation) => (
                        <ObservationCard key={observation.check_id + observation.title} observation={observation} />
                      ))
                    )}
                  </div>
                </TabsContent>

                <TabsContent value="evidence" className="pt-3">
                  <Card>
                    <CardHeader className="pb-2">
                      <CardTitle className="text-sm">证据文件</CardTitle>
                      <CardDescription>内容寻址存储；文件位于 EASec runs 目录</CardDescription>
                    </CardHeader>
                    <CardContent className="space-y-2 text-xs">
                      {(detail.observations || [])
                        .flatMap((observation) => observation.evidence || [])
                        .slice(0, 40)
                        .map((item, index) => (
                          <div
                            key={`${item.id}-${index}`}
                            className="flex flex-wrap items-center justify-between gap-2 rounded-md border p-2"
                          >
                            <div className="min-w-0">
                              <div className="truncate font-mono text-[11px]">{item.name || item.id}</div>
                              <div className="truncate text-[10px] text-muted-foreground">{item.path}</div>
                            </div>
                            <Badge variant="outline" className="text-[10px]">
                              {fmtBytes(item.size)}
                            </Badge>
                          </div>
                        ))}
                      {detail.evidence_count === 0 ? (
                        <p className="text-muted-foreground">没有证据文件。</p>
                      ) : null}
                    </CardContent>
                  </Card>
                </TabsContent>
              </Tabs>
            </div>
          ) : null}
        </div>
      </SheetContent>
    </Sheet>
  );
}

export function AppsTab({
  analyses,
  onRefresh,
  onUseProfile,
}: {
  analyses: AnalysisSummary[];
  onRefresh: () => Promise<void> | void;
  onUseProfile: (profilePath: string, target?: string) => void;
}) {
  const [uploading, setUploading] = React.useState(false);
  const [search, setSearch] = React.useState("");
  const [selectedId, setSelectedId] = React.useState<string | null>(null);
  const [detailOpen, setDetailOpen] = React.useState(false);
  const [pipelineAnalysisId, setPipelineAnalysisId] = React.useState<string | null>(null);
  const inputRef = React.useRef<HTMLInputElement>(null);

  const filtered = analyses.filter((analysis) => {
    const q = search.trim().toLowerCase();
    if (!q) return true;
    return [analysis.id, analysis.package, analysis.vendor, analysis.category, analysis.version]
      .filter(Boolean)
      .some((value) => String(value).toLowerCase().includes(q));
  });

  const upload = async (file: File) => {
    if (!file.name.toLowerCase().endsWith(".apk") && !file.name.toLowerCase().endsWith(".zip")) {
      toast.error("仅支持 .apk/.zip");
      return;
    }
    setUploading(true);
    try {
      const token = auth.getToken();
      const form = new FormData();
      form.append("file", file, file.name);
      const response = await fetch("/api/device-assessment/app/upload", {
        method: "POST",
        headers: token ? { Authorization: `Bearer ${token}` } : undefined,
        body: form,
      });
      if (response.status === 401) {
        auth.clearToken();
        window.location.href = "/login";
        return;
      }
      if (!response.ok) {
        let message = `HTTP ${response.status}`;
        try {
          const payload = (await response.json()) as { detail?: string; error?: string };
          message = payload.detail || payload.error || message;
        } catch {
          // Keep status fallback.
        }
        throw new Error(message);
      }
      const analysis = (await response.json()) as AnalysisSummary & { profile_path?: string };
      toast.success(`APK 分析完成：${analysis.package || analysis.id}`);
      await onRefresh();
      setSelectedId(analysis.id);
      setDetailOpen(true);
    } catch (error) {
      toast.error(`上传失败：${String(error)}`);
    } finally {
      setUploading(false);
    }
  };

  return (
    <div className="flex flex-col gap-4">
      <Card>
        <CardHeader>
          <SectionHeading
            title={
              <>
                <UploadIcon className="size-4 text-muted-foreground" />
                APP 逆向
              </>
            }
            description="上传设备 APK，自动解析 Manifest、AXML、DEX 字符串、URL、BLE UUID、硬编码凭据并生成 DeviceProfile"
            actions={
              <Button size="sm" disabled={uploading} onClick={() => inputRef.current?.click()}>
                {uploading ? <Loader2Icon className="size-4 animate-spin" /> : <UploadIcon className="size-4" />}
                {uploading ? "分析中…" : "上传 APK"}
              </Button>
            }
          />
          <input
            ref={inputRef}
            type="file"
            accept=".apk,.zip"
            className="hidden"
            onChange={(event) => {
              const file = event.target.files?.[0];
              if (file) void upload(file);
              event.target.value = "";
            }}
          />
        </CardHeader>
        <CardContent>
          <div
            className="flex min-h-24 flex-col items-center justify-center rounded-lg border border-dashed p-6 text-center transition-colors hover:border-blue-500/40 hover:bg-blue-500/5"
            onDragOver={(event) => {
              event.preventDefault();
            }}
            onDrop={(event) => {
              event.preventDefault();
              const file = event.dataTransfer.files?.[0];
              if (file && !uploading) void upload(file);
            }}
          >
            <UploadIcon className="size-6 text-muted-foreground" />
            <p className="mt-2 text-sm">拖拽 APK 到这里，或点击右上角上传</p>
            <p className="mt-1 text-xs text-muted-foreground">
              单文件 ≤ 300MB；云端接口只做清单，不会主动请求第三方
            </p>
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <SectionHeading
            title={
              <>
                <SmartphoneIcon className="size-4 text-muted-foreground" />
                已分析 APP
              </>
            }
            description="点击任意一行查看设备画像、端点、协议面、静态发现和证据"
            actions={
              <div className="relative">
                <SearchIcon className="absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-muted-foreground" />
                <Input
                  value={search}
                  onChange={(event) => setSearch(event.target.value)}
                  placeholder="搜索包名/厂商"
                  className="h-8 w-52 pl-7 text-xs"
                />
              </div>
            }
          />
        </CardHeader>
        <CardContent>
          <div className="overflow-x-auto rounded-lg border">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>包名 / 分析 ID</TableHead>
                  <TableHead>版本</TableHead>
                  <TableHead>框架</TableHead>
                  <TableHead>端点</TableHead>
                  <TableHead>发现</TableHead>
                  <TableHead>时间</TableHead>
                  <TableHead className="text-right">操作</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {filtered.length === 0 ? (
                  <TableRow>
                    <TableCell colSpan={7} className="py-10 text-center text-sm text-muted-foreground">
                      还没有 APP 分析。上传一个设备 APK 开始。
                    </TableCell>
                  </TableRow>
                ) : (
                  filtered.map((analysis) => (
                    <TableRow
                      key={analysis.id}
                      className="cursor-pointer"
                      onClick={() => {
                        setSelectedId(analysis.id);
                        setDetailOpen(true);
                      }}
                    >
                      <TableCell>
                        <div className="font-mono text-xs">{analysis.package || analysis.id}</div>
                        <div className="text-[11px] text-muted-foreground">{analysis.id}</div>
                      </TableCell>
                      <TableCell className="text-xs">{analysis.version || "—"}</TableCell>
                      <TableCell>
                        <div className="flex flex-wrap gap-1">
                          {(analysis.frameworks || []).map((framework) => (
                            <Badge key={framework} variant="outline" className="text-[10px]">
                              {framework}
                            </Badge>
                          ))}
                        </div>
                      </TableCell>
                      <TableCell className="text-xs">
                        {analysis.endpoints || 0}
                        <span className="text-muted-foreground"> / {analysis.cloud_endpoints || 0} 云</span>
                      </TableCell>
                      <TableCell>
                        <div className="flex items-center gap-1 text-xs">
                          <BugIcon className="size-3.5 text-muted-foreground" />
                          {analysis.observations || 0}
                          {analysis.secrets ? (
                            <Badge variant="outline" className="ml-1 border-red-500/30 bg-red-500/10 text-[10px] text-red-300">
                              {analysis.secrets} secrets
                            </Badge>
                          ) : null}
                        </div>
                      </TableCell>
                      <TableCell className="text-[11px] text-muted-foreground">
                        {fmtTime(analysis.created_at)}
                      </TableCell>
                      <TableCell className="text-right">
                        <div className="flex justify-end gap-1">
                          <Button
                            size="sm"
                            variant="outline"
                            onClick={(event) => {
                              event.stopPropagation();
                              setPipelineAnalysisId(analysis.id);
                            }}
                          >
                            <ZapIcon className="size-3.5" />
                            一键评估
                          </Button>
                          <Button
                            size="sm"
                            variant="ghost"
                            onClick={(event) => {
                              event.stopPropagation();
                              setSelectedId(analysis.id);
                              setDetailOpen(true);
                            }}
                          >
                            详情
                            <ChevronRightIcon className="size-3.5" />
                          </Button>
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

      <AnalysisDetailSheet
        analysisId={selectedId}
        open={detailOpen}
        onOpenChange={setDetailOpen}
        onUseProfile={onUseProfile}
        onPipeline={(id) => setPipelineAnalysisId(id)}
      />
      <PipelineDialog
        analysisId={pipelineAnalysisId}
        open={Boolean(pipelineAnalysisId)}
        onOpenChange={(next) => {
          if (!next) setPipelineAnalysisId(null);
        }}
      />
    </div>
  );
}
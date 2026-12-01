"use client";

import * as React from "react";

import {
  ArrowUpRightIcon,
  CheckCircle2Icon,
  Loader2Icon,
  PlayIcon,
  XCircleIcon,
  ZapIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { NativeSelect } from "@/components/ui/native-select";
import { Spinner } from "@/components/ui/spinner";
import { Switch } from "@/components/ui/switch";
import { http } from "@/lib/api";

import type { AnalysisDetail, DeviceProfile, ProfileSummary } from "./types";

interface TaskLite {
  id: string;
  name?: string;
  description?: string;
  status?: string;
}

interface PipelineStep {
  name: string;
  status: string;
  detail?: string;
  at?: string;
}

interface DevicePipeline {
  id: string;
  status: string;
  stage: string;
  analysis_id: string;
  profile_path?: string;
  campaign_id?: string;
  task_id?: number;
  mode?: string;
  target: string;
  firmware_path?: string;
  safety: string;
  warning?: string;
  error?: string;
  result?: {
    created?: number;
    updated?: number;
    skipped?: number;
    errors?: string[];
  };
  steps?: PipelineStep[];
}

const TERMINAL = new Set(["completed", "failed"]);

export function PipelineDialog({
  analysisId,
  open,
  onOpenChange,
}: {
  analysisId: string | null;
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  const [profiles, setProfiles] = React.useState<ProfileSummary[]>([]);
  const [tasks, setTasks] = React.useState<TaskLite[]>([]);
  const [detail, setDetail] = React.useState<AnalysisDetail | null>(null);
  const [loadingMeta, setLoadingMeta] = React.useState(false);
  const [starting, setStarting] = React.useState(false);
  const [pipeline, setPipeline] = React.useState<DevicePipeline | null>(null);
  const [error, setError] = React.useState("");
  const [form, setForm] = React.useState({
    mode: "online",
    target: "",
    base_profile_path: "",
    task_id: "",
    has_firmware: false,
    firmware_path: "",
    safety: "read_only",
    verify_pocs: true,
    allow_intrusive: false,
  });

  React.useEffect(() => {
    if (!open || !analysisId) return;
    let disposed = false;
    setPipeline(null);
    setError("");
    setLoadingMeta(true);
    Promise.all([
      http<ProfileSummary[]>("/device-assessment/profiles").catch(() => []),
      http<{ tasks?: TaskLite[] }>("/tasks").catch(() => ({ tasks: [] })),
      http<AnalysisDetail>(`/device-assessment/app/analyses/${encodeURIComponent(analysisId)}`).catch(() => null),
    ])
      .then(([profileRows, taskPayload, analysisDetail]) => {
        if (disposed) return;
        setProfiles(Array.isArray(profileRows) ? profileRows : []);
        setTasks(Array.isArray(taskPayload.tasks) ? taskPayload.tasks : []);
        setDetail(analysisDetail);
        const profile = analysisDetail?.profile;
        const hosts = profile?.hosts || [];
        const vendor = profile?.vendor || analysisDetail?.summary?.vendor || "";
        const category = profile?.category || analysisDetail?.summary?.category || "";
        const vendorMatch = profileRows.find(
          (item) => vendor && item.vendor && item.vendor.toLowerCase() === vendor.toLowerCase(),
        );
        const categoryMatch = profileRows.find((item) => category && item.category === category);
        setForm((prev) => ({
          ...prev,
          target: prev.target || hosts[0] || "",
          base_profile_path: prev.base_profile_path || vendorMatch?.path || categoryMatch?.path || "",
        }));
      })
      .finally(() => {
        if (!disposed) setLoadingMeta(false);
      });
    return () => {
      disposed = true;
    };
  }, [analysisId, open]);

  React.useEffect(() => {
    if (!form.base_profile_path) return;
    const match = profiles.find((item) => item.path === form.base_profile_path);
    if (!match?.id) return;
    let disposed = false;
    http<{ profile: DeviceProfile }>(`/device-assessment/profiles/${encodeURIComponent(match.id)}`)
      .then((payload) => {
        if (disposed) return;
        const host = payload.profile?.hosts?.[0];
        if (host) {
          setForm((prev) => ({ ...prev, target: host }));
        }
      })
      .catch(() => undefined);
    return () => {
      disposed = true;
    };
  }, [form.base_profile_path, profiles]);

  React.useEffect(() => {
    if (!pipeline || TERMINAL.has(pipeline.status)) return;
    const timer = window.setInterval(() => {
      http<DevicePipeline>(`/device-assessment/pipelines/${encodeURIComponent(pipeline.id)}`)
        .then((next) => {
          setPipeline(next);
          if (next.status === "completed") {
            toast.success("一键评估完成，findings 已导入");
          } else if (next.status === "failed") {
            toast.error(`一键评估失败：${next.error || next.stage}`);
          }
        })
        .catch(() => undefined);
    }, 2000);
    return () => window.clearInterval(timer);
  }, [pipeline]);

  const start = async () => {
    if (!analysisId) return;
    if (form.mode === "online" && !form.target.trim()) {
      toast.error("在线模式必须填写真实设备目标地址");
      return;
    }
    if (form.safety === "intrusive" && !form.allow_intrusive) {
      toast.error("intrusive 需要同时开启“允许 intrusive”");
      return;
    }
    setStarting(true);
    setError("");
    try {
      const created = await http<DevicePipeline>("/device-assessment/pipelines", {
        method: "POST",
        body: JSON.stringify({
          analysis_id: analysisId,
          mode: form.mode,
          target: form.mode === "online" ? form.target.trim() : "",
          base_profile_path: form.base_profile_path || "",
          firmware_path: form.has_firmware ? form.firmware_path.trim() : "",
          task_id: form.task_id ? Number(form.task_id) : 0,
          safety: form.safety,
          verify_pocs: form.verify_pocs,
          allow_intrusive: form.allow_intrusive,
        }),
      });
      setPipeline(created);
      toast.success("一键评估已启动");
    } catch (err) {
      setError(String(err));
      toast.error(`启动失败：${String(err)}`);
    } finally {
      setStarting(false);
    }
  };

  const running = pipeline && !TERMINAL.has(pipeline.status);

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <ZapIcon className="size-4 text-amber-400" />
            一键实机评估
          </DialogTitle>
          <DialogDescription>
            APK 画像 → 自动合并设备基线 → 离线 Mock 或在线实机检测 → PoC 验证 → findings 导入任务。
            离线模式不接触真实设备；固件可选，不提供也能评估。
          </DialogDescription>
        </DialogHeader>

        {loadingMeta ? (
          <div className="flex items-center gap-2 py-8 text-sm text-muted-foreground">
            <Spinner />
            加载 APP 画像与设备模板…
          </div>
        ) : pipeline ? (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center gap-2">
              <Badge variant="outline" className="font-mono text-[10px]">
                {pipeline.id}
              </Badge>
              <Badge
                variant="outline"
                className={
                  pipeline.status === "completed"
                    ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                    : pipeline.status === "failed"
                      ? "border-red-500/30 bg-red-500/10 text-red-300"
                      : "border-blue-500/30 bg-blue-500/10 text-blue-300"
                }
              >
                {pipeline.status}
              </Badge>
              {pipeline.mode ? (
                <Badge variant="outline" className="text-[10px]">
                  {pipeline.mode === "offline" ? "离线 Mock" : "在线实机"}
                </Badge>
              ) : null}
              {pipeline.campaign_id ? (
                <span className="font-mono text-[11px] text-muted-foreground">{pipeline.campaign_id}</span>
              ) : null}
            </div>

            <div className="space-y-2">
              {(pipeline.steps || []).map((step, index) => (
                <div key={`${step.name}-${index}`} className="flex items-start gap-2 rounded-lg border p-2 text-xs">
                  {step.status === "running" ? (
                    <Loader2Icon className="mt-0.5 size-3.5 animate-spin text-blue-400" />
                  ) : step.status === "failed" ? (
                    <XCircleIcon className="mt-0.5 size-3.5 text-red-400" />
                  ) : (
                    <CheckCircle2Icon className="mt-0.5 size-3.5 text-emerald-400" />
                  )}
                  <div className="min-w-0 flex-1">
                    <div className="font-medium">{step.name}</div>
                    <div className="text-muted-foreground">{step.detail || step.status}</div>
                  </div>
                </div>
              ))}
            </div>

            {pipeline.warning ? (
              <div className="rounded-lg border border-amber-500/30 bg-amber-500/5 p-3 text-xs text-amber-200">
                {pipeline.warning}
              </div>
            ) : null}

            {pipeline.error ? (
              <div className="rounded-lg border border-red-500/30 bg-red-500/5 p-3 text-xs text-red-300">
                {pipeline.error}
              </div>
            ) : null}

            {pipeline.status === "completed" && pipeline.result ? (
              <div className="rounded-lg border border-emerald-500/30 bg-emerald-500/5 p-3 text-xs">
                <div className="font-medium text-emerald-300">
                  新增 {pipeline.result.created ?? 0} · 更新 {pipeline.result.updated ?? 0} · 跳过{" "}
                  {pipeline.result.skipped ?? 0}
                </div>
                {pipeline.result.errors?.length ? (
                  <div className="mt-1 text-red-300">{pipeline.result.errors.join("；")}</div>
                ) : null}
              </div>
            ) : null}
          </div>
        ) : (
          <div className="space-y-4">
            <div className="grid gap-3 sm:grid-cols-2">
              <div className="space-y-1.5">
                <Label>验证模式</Label>
                <NativeSelect
                  value={form.mode}
                  onChange={(event) => setForm((prev) => ({ ...prev, mode: event.target.value }))}
                >
                  <option value="online">在线（真实设备）</option>
                  <option value="offline">离线（内置 Mock，不接触设备）</option>
                </NativeSelect>
                <p className="text-xs text-muted-foreground">
                  {form.mode === "offline"
                    ? "使用 EASec 内置 Mock 设备验证检测与 PoC，不需要真实设备。"
                    : "需要填写授权范围内的真实设备地址。"}
                </p>
              </div>
              <div className="space-y-1.5">
                <Label>关联任务</Label>
                <NativeSelect
                  value={form.task_id}
                  onChange={(event) => setForm((prev) => ({ ...prev, task_id: event.target.value }))}
                >
                  <option value="">不关联</option>
                  {tasks.map((task) => (
                    <option key={task.id} value={task.id}>
                      #{task.id} {task.name || task.description || "未命名任务"}
                    </option>
                  ))}
                </NativeSelect>
              </div>
            </div>

            <div className="grid gap-3 sm:grid-cols-2">
              <div className="space-y-1.5">
                <Label>目标地址</Label>
                <Input
                  value={form.target}
                  disabled={form.mode === "offline"}
                  onChange={(event) => setForm((prev) => ({ ...prev, target: event.target.value }))}
                  placeholder={form.mode === "offline" ? "离线模式使用内置 Mock" : "192.168.5.2"}
                  className="font-mono text-xs"
                />
              </div>
              <div className="space-y-1.5">
                <div className="flex items-center justify-between">
                  <Label>固件（可选）</Label>
                  <Switch
                    checked={form.has_firmware}
                    onCheckedChange={(checked) => setForm((prev) => ({ ...prev, has_firmware: checked }))}
                  />
                </div>
                <Input
                  value={form.firmware_path}
                  disabled={!form.has_firmware}
                  onChange={(event) => setForm((prev) => ({ ...prev, firmware_path: event.target.value }))}
                  placeholder="F:/.../firmware.bin"
                  className="font-mono text-xs"
                />
                <p className="text-xs text-muted-foreground">
                  不提供固件也能评估；填写后写入校准 Profile 和流水线记录。
                </p>
              </div>
            </div>

            <div className="space-y-1.5">
              <Label>设备基线 Profile</Label>
              <NativeSelect
                value={form.base_profile_path}
                onChange={(event) => setForm((prev) => ({ ...prev, base_profile_path: event.target.value }))}
              >
                <option value="">仅用 APK 画像（可能缺真实主机/固件路径）</option>
                {profiles.map((profile) => (
                  <option key={profile.path} value={profile.path}>
                    {profile.name || profile.id} · {profile.category || "device"}
                  </option>
                ))}
              </NativeSelect>
              <p className="text-xs text-muted-foreground">
                自动优先匹配同厂商/同类别模板；APK 画像只补充 APP、BLE、云端与缺失端点。
              </p>
            </div>

            <div className="grid gap-3 sm:grid-cols-2">
              <div className="space-y-1.5">
                <Label>安全等级</Label>
                <NativeSelect
                  value={form.safety}
                  onChange={(event) => {
                    const safety = event.target.value;
                    setForm((prev) => ({
                      ...prev,
                      safety,
                      allow_intrusive: safety === "intrusive" ? prev.allow_intrusive : false,
                    }));
                  }}
                >
                  <option value="read_only">只读（推荐）</option>
                  <option value="reversible">可逆</option>
                  <option value="intrusive">侵入（需授权）</option>
                </NativeSelect>
              </div>
              <div className="space-y-2 rounded-lg border p-3 text-xs">
                <label className="flex items-center justify-between gap-2">
                  <span>自动验证 PoC</span>
                  <Switch
                    checked={form.verify_pocs}
                    onCheckedChange={(checked) => setForm((prev) => ({ ...prev, verify_pocs: checked }))}
                  />
                </label>
                <label className="flex items-center justify-between gap-2">
                  <span>允许 intrusive</span>
                  <Switch
                    checked={form.allow_intrusive}
                    disabled={form.safety !== "intrusive"}
                    onCheckedChange={(checked) => setForm((prev) => ({ ...prev, allow_intrusive: checked }))}
                  />
                </label>
              </div>
            </div>

            {detail?.profile ? (
              <div className="rounded-lg border bg-muted/20 p-3 text-xs">
                <div className="font-medium">{detail.profile.name}</div>
                <div className="mt-1 flex flex-wrap gap-1">
                  <Badge variant="outline" className="text-[10px]">
                    {detail.profile.vendor || "unknown"} / {detail.profile.model || "—"}
                  </Badge>
                  <Badge variant="outline" className="text-[10px]">
                    {detail.profile.hosts?.[0] || "no host"}
                  </Badge>
                  <Badge variant="outline" className="text-[10px]">
                    {detail.profile.endpoints?.length || 0} endpoints
                  </Badge>
                </div>
              </div>
            ) : null}

            {error ? (
              <div className="rounded-lg border border-red-500/30 bg-red-500/5 p-2 text-xs text-red-300">{error}</div>
            ) : null}
          </div>
        )}

        <DialogFooter>
          {pipeline ? (
            <>
              <Button variant="outline" onClick={() => onOpenChange(false)}>
                关闭
              </Button>
              {pipeline.status === "completed" ? (
                <Button asChild>
                  <a href="/function/device-assessment" target="_blank" rel="noreferrer">
                    查看评估结果
                    <ArrowUpRightIcon className="size-4" />
                  </a>
                </Button>
              ) : null}
            </>
          ) : (
            <>
              <Button variant="outline" onClick={() => onOpenChange(false)} disabled={starting}>
                取消
              </Button>
              <Button onClick={() => void start()} disabled={starting || loadingMeta}>
                {starting ? <Loader2Icon className="size-4 animate-spin" /> : <PlayIcon className="size-4" />}
                {starting ? "启动中…" : "启动一键评估"}
              </Button>
            </>
          )}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
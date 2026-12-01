"use client";

import * as React from "react";

import {
  AlertTriangleIcon,
  BotIcon,
  CpuIcon,
  Loader2Icon,
  PlayIcon,
  RefreshCwIcon,
  ShieldCheckIcon,
  SmartphoneIcon,
} from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { NativeSelect } from "@/components/ui/native-select";
import { Switch } from "@/components/ui/switch";
import { http } from "@/lib/api";

import type { CampaignForm, DeviceProfile, Pack, ProfileSummary } from "./types";
import { SectionHeading } from "./shared";

export function LiveTab({
  form,
  setForm,
  profiles,
  packs,
  starting,
  onStart,
  onRefresh,
}: {
  form: CampaignForm;
  setForm: React.Dispatch<React.SetStateAction<CampaignForm>>;
  profiles: ProfileSummary[];
  packs: Pack[];
  starting: boolean;
  onStart: () => Promise<boolean>;
  onRefresh: () => Promise<void> | void;
}) {
  const [profileId, setProfileId] = React.useState("");
  const [profileDetail, setProfileDetail] = React.useState<DeviceProfile | null>(null);
  const [loadingProfile, setLoadingProfile] = React.useState(false);

  React.useEffect(() => {
    if (!form.profile_path) return;
    const match = profiles.find((profile) => profile.path === form.profile_path);
    if (match?.id && match.id !== profileId) setProfileId(match.id);
  }, [form.profile_path, profiles, profileId]);

  React.useEffect(() => {
    if (!profileId) {
      setProfileDetail(null);
      return;
    }
    let disposed = false;
    setLoadingProfile(true);
    http<{ path: string; profile: DeviceProfile }>(`/device-assessment/profiles/${encodeURIComponent(profileId)}`)
      .then((payload) => {
        if (disposed) return;
        setProfileDetail(payload.profile);
        setForm((prev) => ({
          ...prev,
          profile_path: payload.path,
          target: payload.profile?.hosts?.[0] || prev.target,
          mock: false,
        }));
      })
      .catch(() => {
        if (!disposed) setProfileDetail(null);
      })
      .finally(() => {
        if (!disposed) setLoadingProfile(false);
      });
    return () => {
      disposed = true;
    };
  }, [profileId, setForm]);

  const update = (patch: Partial<CampaignForm>) => {
    setForm((prev) => ({ ...prev, ...patch }));
  };

  const togglePack = (id: string) => {
    setForm((prev) => ({
      ...prev,
      packs: prev.packs.includes(id) ? prev.packs.filter((item) => item !== id) : [...prev.packs, id],
    }));
  };

  return (
    <div className="grid gap-4 xl:grid-cols-[1.25fr_1fr]">
      <Card>
        <CardHeader>
          <SectionHeading
            title={
              <>
                <SmartphoneIcon className="size-4 text-muted-foreground" />
                新建评估
              </>
            }
            description="选择设备 Profile 与检测包；实机默认只读，PoC 可在任务详情中逐条验证"
            actions={<Badge variant="outline">{form.mock ? "Mock" : "Live"}</Badge>}
          />
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="grid gap-3 sm:grid-cols-2">
            <div className="space-y-1.5">
              <Label>模式</Label>
              <NativeSelect
                value={form.mock ? "mock" : "live"}
                onChange={(event) => {
                  const mock = event.target.value === "mock";
                  update({ mock, target: mock ? "127.0.0.1" : form.target === "127.0.0.1" ? "192.168.5.2" : form.target });
                }}
              >
                <option value="mock">实验室 Mock</option>
                <option value="live">真实设备</option>
              </NativeSelect>
            </div>
            <div className="space-y-1.5">
              <Label>安全等级</Label>
              <NativeSelect
                value={form.safety}
                onChange={(event) => {
                  const safety = event.target.value;
                  update({ safety, allow_intrusive: safety === "intrusive" ? form.allow_intrusive : false });
                }}
              >
                <option value="read_only">只读（推荐）</option>
                <option value="reversible">可逆</option>
                <option value="intrusive">侵入（需授权）</option>
              </NativeSelect>
            </div>
          </div>

          <div className="space-y-1.5">
            <Label>设备模板</Label>
            <NativeSelect
              value={profileId}
              onChange={(event) => setProfileId(event.target.value)}
              disabled={form.mock || loadingProfile}
            >
              <option value="">手动输入 Profile 路径</option>
              {profiles.map((profile) => (
                <option key={profile.path} value={profile.id || ""}>
                  {profile.name || profile.id} · {profile.category || "device"} · {profile.endpoints || 0} endpoints
                </option>
              ))}
            </NativeSelect>
            <p className="text-xs text-muted-foreground">
              Mock 模式可留空；实机建议从模板选择，会自动填入第一个主机。
            </p>
          </div>

          <div className="space-y-1.5">
            <Label>Profile 路径</Label>
            <Input
              value={form.profile_path}
              onChange={(event) => update({ profile_path: event.target.value })}
              placeholder="F:/CC-projects/Dodot/EASec/profiles/dobot_rover.yaml"
              className="font-mono text-xs"
            />
            {profileDetail ? (
              <div className="flex flex-wrap gap-1 pt-1">
                <Badge variant="outline" className="text-[10px]">
                  {profileDetail.name}
                </Badge>
                <Badge variant="outline" className="text-[10px]">
                  {profileDetail.endpoints?.length || 0} endpoints
                </Badge>
                {(profileDetail.hosts || []).slice(0, 4).map((host) => (
                  <Badge key={host} variant="outline" className="font-mono text-[10px]">
                    {host}
                  </Badge>
                ))}
              </div>
            ) : null}
          </div>

          <div className="space-y-1.5">
            <Label>目标地址</Label>
            <Input
              value={form.target}
              disabled={form.mock}
              onChange={(event) => update({ target: event.target.value })}
              placeholder="192.168.5.2"
              className="font-mono text-xs"
            />
            <p className="text-xs text-muted-foreground">
              Mock 固定 127.0.0.1；实机填写授权范围内的内网地址。ScopeGuard 会拒绝范围外目标。
            </p>
          </div>

          <div className="grid gap-3 sm:grid-cols-2">
            <label className="flex items-center justify-between rounded-lg border p-3">
              <span className="flex items-center gap-2 text-sm">
                <ShieldCheckIcon className="size-4 text-emerald-400" />
                自动验证 PoC
              </span>
              <Switch
                checked={form.verify_pocs}
                onCheckedChange={(checked) => update({ verify_pocs: checked })}
              />
            </label>
            <label className="flex items-center justify-between rounded-lg border p-3">
              <span className="flex items-center gap-2 text-sm">
                <AlertTriangleIcon className="size-4 text-orange-400" />
                允许 intrusive
              </span>
              <Switch
                checked={form.allow_intrusive}
                disabled={form.safety !== "intrusive"}
                onCheckedChange={(checked) => update({ allow_intrusive: checked })}
              />
            </label>
          </div>

          {form.safety === "intrusive" ? (
            <div className="rounded-lg border border-red-500/30 bg-red-500/5 p-3 text-xs text-red-200">
              intrusive 检测可能修改设备状态。请确认已获得书面授权，并理解运动/急停/OTA 类动作不在自动执行范围。
            </div>
          ) : null}

          <div className="flex flex-wrap gap-2">
            <Button className="flex-1" onClick={() => void onStart()} disabled={starting}>
              {starting ? <Loader2Icon className="size-4 animate-spin" /> : <PlayIcon className="size-4" />}
              {starting ? "提交中…" : "启动评估"}
            </Button>
            <Button variant="outline" onClick={() => void onRefresh()} disabled={starting}>
              <RefreshCwIcon className="size-4" />
              刷新
            </Button>
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <SectionHeading
            title={
              <>
                <CpuIcon className="size-4 text-muted-foreground" />
                检测包
              </>
            }
            description="不选则按设备类型与安全等级自动选择；选择后只运行选中的包"
            actions={
              <Badge variant="outline">
                {form.packs.length ? `${form.packs.length} 选中` : "自动"}
              </Badge>
            }
          />
        </CardHeader>
        <CardContent className="space-y-2">
          {packs.map((pack) => {
            const checked = form.packs.includes(pack.id);
            return (
              <label
                key={pack.id}
                className="flex cursor-pointer items-start gap-3 rounded-lg border p-3 transition-colors hover:bg-muted/40"
              >
                <input
                  type="checkbox"
                  className="mt-0.5 size-4"
                  checked={checked}
                  onChange={() => togglePack(pack.id)}
                />
                <span className="min-w-0">
                  <span className="flex flex-wrap items-center gap-2">
                    <span className="text-sm font-medium">{pack.name}</span>
                    <Badge variant="outline" className="font-mono text-[10px]">
                      {pack.id}
                    </Badge>
                    <Badge variant="outline" className="text-[10px]">
                      {pack.checks?.length || 0} checks
                    </Badge>
                  </span>
                  <span className="mt-1 block text-xs text-muted-foreground line-clamp-2">
                    {pack.description || "—"}
                  </span>
                </span>
              </label>
            );
          })}
          <div className="rounded-lg border border-dashed p-3 text-xs text-muted-foreground">
            <BotIcon className="mb-1 size-4" />
            只读模式下，intrusive 检测项会被自动过滤；`RD-RCE-001` 等命令注入项需要显式 intrusive + 授权。
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
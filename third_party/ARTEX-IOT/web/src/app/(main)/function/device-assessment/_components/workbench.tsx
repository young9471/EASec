"use client";

import * as React from "react";

import {
  BookOpenIcon,
  BugIcon,
  RefreshCwIcon,
  ShieldCheckIcon,
  SmartphoneIcon,
  UploadIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Spinner } from "@/components/ui/spinner";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { http } from "@/lib/api";

import { AppsTab } from "./apps-tab";
import { CampaignsTab, CampaignDetailSheet } from "./campaigns-tab";
import { KnowledgeTab } from "./knowledge-tab";
import { LiveTab } from "./live-tab";
import { OverviewTab } from "./overview-tab";
import type {
  AnalysisSummary,
  Campaign,
  CampaignForm,
  EasecHealth,
  Overview,
  Pack,
  ProfileSummary,
  StartCampaignResult,
} from "./types";

const INITIAL_FORM: CampaignForm = {
  mock: true,
  profile_path: "",
  target: "127.0.0.1",
  safety: "read_only",
  verify_pocs: true,
  allow_intrusive: false,
  packs: [],
};

export function DeviceAssessmentWorkbench({ initialTab = "overview" }: { initialTab?: string }) {
  const [tab, setTab] = React.useState(initialTab);
  const [health, setHealth] = React.useState<EasecHealth | null>(null);
  const [overview, setOverview] = React.useState<Overview | null>(null);
  const [campaigns, setCampaigns] = React.useState<Campaign[]>([]);
  const [analyses, setAnalyses] = React.useState<AnalysisSummary[]>([]);
  const [profiles, setProfiles] = React.useState<ProfileSummary[]>([]);
  const [packs, setPacks] = React.useState<Pack[]>([]);
  const [loading, setLoading] = React.useState(false);
  const [starting, setStarting] = React.useState(false);
  const [form, setForm] = React.useState<CampaignForm>(INITIAL_FORM);
  const [selectedCampaignId, setSelectedCampaignId] = React.useState<string | null>(null);
  const [campaignOpen, setCampaignOpen] = React.useState(false);
  const [defaultTaskId, setDefaultTaskId] = React.useState<number | undefined>();

  React.useEffect(() => {
    if (typeof window === "undefined") return;
    const raw = new URLSearchParams(window.location.search).get("task");
    const parsed = raw ? Number(raw) : NaN;
    if (Number.isInteger(parsed) && parsed > 0) setDefaultTaskId(parsed);
  }, []);

  const load = React.useCallback(async () => {
    setLoading(true);
    try {
      const [healthPayload, overviewPayload, campaignPayload, analysisPayload, profilePayload, packPayload] =
        await Promise.all([
          http<EasecHealth>("/device-assessment/health").catch((error) => ({
            configured: true,
            reachable: false,
            base_url: "",
            error: String(error),
          })),
          http<Overview>("/device-assessment/overview").catch(() => null),
          http<Campaign[]>("/device-assessment/campaigns").catch(() => []),
          http<AnalysisSummary[]>("/device-assessment/app/analyses").catch(() => []),
          http<ProfileSummary[]>("/device-assessment/profiles").catch(() => []),
          http<Pack[]>("/device-assessment/packs").catch(() => []),
        ]);
      setHealth(healthPayload as EasecHealth);
      setOverview(overviewPayload as Overview | null);
      setCampaigns(Array.isArray(campaignPayload) ? campaignPayload : []);
      setAnalyses(Array.isArray(analysisPayload) ? analysisPayload : []);
      setProfiles(Array.isArray(profilePayload) ? profilePayload : []);
      setPacks(Array.isArray(packPayload) ? packPayload : []);
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  const hasActiveJob = campaigns.some(
    (campaign) => campaign.status === "queued" || campaign.status === "running",
  );

  React.useEffect(() => {
    if (!hasActiveJob) return;
    const timer = window.setInterval(() => {
      void load();
    }, 5000);
    return () => window.clearInterval(timer);
  }, [hasActiveJob, load]);

  const startCampaign = React.useCallback(
    async (override: Partial<CampaignForm> = {}): Promise<boolean> => {
      const payload = { ...form, ...override };
      if (!payload.mock && !payload.profile_path.trim()) {
        toast.error("实机评估必须提供 Profile 路径");
        return false;
      }
      if (!payload.mock && !payload.target.trim()) {
        toast.error("实机评估必须提供目标地址");
        return false;
      }
      if (payload.safety === "intrusive" && !payload.allow_intrusive) {
        toast.error("intrusive 需要同时开启“允许 intrusive”");
        return false;
      }
      setStarting(true);
      try {
        const result = await http<StartCampaignResult>("/device-assessment/campaigns", {
          method: "POST",
          body: JSON.stringify({
            mock: payload.mock,
            profile_path: payload.mock ? payload.profile_path.trim() || null : payload.profile_path.trim(),
            target: payload.mock ? null : payload.target.trim(),
            safety: payload.safety,
            verify_pocs: payload.verify_pocs,
            allow_intrusive: payload.allow_intrusive,
            packs: payload.packs.length ? payload.packs : null,
          }),
        });
        toast.success(`评估已启动：${result.job_id}，正在轮询状态`);
        setTab("campaigns");
        await load();
        return true;
      } catch (error) {
        toast.error(`启动失败：${String(error)}`);
        return false;
      } finally {
        setStarting(false);
      }
    },
    [form, load],
  );

  const quickMock = React.useCallback(() => {
    void startCampaign({
      mock: true,
      profile_path: "",
      target: "127.0.0.1",
      safety: "read_only",
      verify_pocs: true,
      allow_intrusive: false,
      packs: [],
    });
  }, [startCampaign]);

  const useProfile = React.useCallback((profilePath: string, target?: string) => {
    setForm((prev) => ({
      ...prev,
      mock: false,
      profile_path: profilePath,
      target: target || (prev.target === "127.0.0.1" ? "192.168.5.2" : prev.target),
    }));
    setTab("live");
    toast.success("已填入 Profile，请确认目标地址与授权范围");
  }, []);

  const openCampaign = React.useCallback((campaign: Campaign) => {
    setSelectedCampaignId(campaign.id);
    setCampaignOpen(true);
  }, []);

  return (
    <div className="flex flex-col gap-4 p-4 lg:p-6">
      <header className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <SmartphoneIcon className="size-5 text-muted-foreground" />
            <h1 className="text-xl font-semibold">
              {tab === "apps"
                ? "APP 逆向"
                : tab === "live"
                  ? "实机验证"
                  : tab === "campaigns"
                    ? "任务与发现"
                    : tab === "knowledge"
                      ? "知识库"
                      : "设备评估"}
            </h1>
            <Badge variant="outline" className="border-blue-500/30 bg-blue-500/10 text-blue-300">
              EASec Platform
            </Badge>
            {health?.reachable ? (
              <Badge
                variant="outline"
                className="border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
              >
                EASec {health.upstream?.version || "online"}
              </Badge>
            ) : (
              <Badge variant="outline" className="border-red-500/30 bg-red-500/10 text-red-300">
                EASec offline
              </Badge>
            )}
          </div>
          <p className="mt-1 max-w-4xl text-sm text-muted-foreground">
            {tab === "apps"
              ? "上传设备 APK，自动解析 Manifest、AXML、DEX、URL、BLE UUID、凭据线索并生成 DeviceProfile。"
              : tab === "live"
                ? "选择 Profile 和目标，只读优先，PoC 可逐条验证；破坏性动作永不自动执行。"
                : "在 EASec 内完成设备 APP 逆向、实机协议检测、PoC 验证与报告；评估能力由 EASec 提供，Go 代理隐藏 Token。"}
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Button variant="outline" size="sm" onClick={() => void load()} disabled={loading}>
            {loading ? <Spinner /> : <RefreshCwIcon className="size-4" />}
            刷新
          </Button>
        </div>
      </header>

      <Tabs value={tab} onValueChange={setTab}>
        <TabsList variant="line" className="w-full justify-start overflow-x-auto">
          <TabsTrigger value="overview">总览</TabsTrigger>
          <TabsTrigger value="apps">
            <UploadIcon className="size-4" />
            APP 逆向
            <Badge variant="outline" className="ml-1 text-[10px]">
              {analyses.length}
            </Badge>
          </TabsTrigger>
          <TabsTrigger value="live">
            <ShieldCheckIcon className="size-4" />
            实机评估
          </TabsTrigger>
          <TabsTrigger value="campaigns">
            <BugIcon className="size-4" />
            任务与发现
            <Badge variant="outline" className="ml-1 text-[10px]">
              {campaigns.length}
            </Badge>
          </TabsTrigger>
          <TabsTrigger value="knowledge">
            <BookOpenIcon className="size-4" />
            知识库
          </TabsTrigger>
        </TabsList>

        <TabsContent value="overview" className="pt-2">
          <OverviewTab
            health={health}
            overview={overview}
            campaigns={campaigns}
            analyses={analyses}
            onOpenCampaign={openCampaign}
            onGoTab={setTab}
            onQuickMock={quickMock}
            starting={starting}
          />
        </TabsContent>

        <TabsContent value="apps" className="pt-2">
          <AppsTab analyses={analyses} onRefresh={load} onUseProfile={useProfile} />
        </TabsContent>

        <TabsContent value="live" className="pt-2">
          <LiveTab
            form={form}
            setForm={setForm}
            profiles={profiles}
            packs={packs}
            starting={starting}
            onStart={() => startCampaign()}
            onRefresh={load}
          />
        </TabsContent>

        <TabsContent value="campaigns" className="pt-2">
          <CampaignsTab
            campaigns={campaigns}
            loading={loading}
            onOpen={openCampaign}
            onGoLive={() => setTab("live")}
            onRefresh={load}
          />
        </TabsContent>

        <TabsContent value="knowledge" className="pt-2">
          <KnowledgeTab health={health} packs={packs} profiles={profiles} onUseProfile={useProfile} />
        </TabsContent>
      </Tabs>

      <CampaignDetailSheet
        campaignId={selectedCampaignId}
        open={campaignOpen}
        onOpenChange={setCampaignOpen}
        onChanged={load}
        defaultTaskId={defaultTaskId}
      />
    </div>
  );
}
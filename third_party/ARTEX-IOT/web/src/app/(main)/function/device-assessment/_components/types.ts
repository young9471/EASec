export interface EasecHealth {
  configured?: boolean;
  reachable?: boolean;
  base_url?: string;
  error?: string;
  upstream?: {
    name?: string;
    version?: string;
    packs?: number;
    runs_root?: string;
  };
}

export interface Campaign {
  id: string;
  run_dir?: string;
  profile?: string;
  profile_id?: string;
  target?: string;
  mode?: string;
  status?: string;
  safety?: string;
  findings?: number;
  verified?: number;
  severity?: Record<string, number>;
  coverage_total?: number;
  coverage_done?: number;
  started_at?: string;
  finished_at?: string;
  error?: string;
  report_ready?: boolean;
  report_html?: string;
}

export interface Overview {
  campaigns?: number;
  findings?: number;
  verified?: number;
  apps?: number;
  packs?: number;
  severity?: Record<string, number>;
  recent?: Campaign[];
  analyses?: AnalysisSummary[];
  runs_root?: string;
}

export interface Finding {
  id: string;
  check_id?: string;
  title: string;
  severity: string;
  cvss?: string;
  cvss_score?: number;
  confidence?: string;
  status?: string;
  component?: string;
  target?: string;
  summary?: string;
  details?: Record<string, unknown>;
  evidence_ids?: string[];
  remediation?: string;
  references?: string[];
  techniques?: string[];
  safety?: string;
  poc_template?: string | null;
  poc_files?: string[];
  verification?: PocVerification;
  tags?: string[];
  created_at?: string;
  campaign_id?: string;
  campaign_name?: string;
}

export interface CoverageItem {
  check_id: string;
  title: string;
  adapter?: string;
  safety?: string;
  outcome?: string;
  reason?: string;
  findings?: number;
  duration_ms?: number;
}

export interface PocVerification {
  verdict?: string;
  oracle?: Record<string, unknown>;
  exit_code?: number;
  stdout?: string;
  stderr?: string;
  duration_ms?: number;
  command?: string[];
  transcript?: string;
  verified_at?: string;
}

export interface PocDetail {
  finding_id: string;
  template?: string;
  path?: string;
  script?: string;
  verification?: PocVerification;
}

export interface AnalysisSummary {
  id: string;
  dir?: string;
  profile_path?: string;
  profile_id?: string;
  package?: string;
  version?: string;
  vendor?: string;
  category?: string;
  frameworks?: string[];
  endpoints?: number;
  cloud_endpoints?: number;
  urls?: number;
  secrets?: number;
  ble_uuids?: number;
  observations?: number;
  apk?: string;
  created_at?: string;
}

export interface EvidenceRef {
  id?: string;
  name?: string;
  path?: string;
  sha256?: string;
  size?: number;
  media_type?: string;
  description?: string;
  created_at?: string;
}

export interface AnalysisObservation {
  check_id: string;
  title: string;
  severity: string;
  confidence?: string;
  summary?: string;
  component?: string;
  target?: string;
  details?: Record<string, unknown>;
  evidence?: EvidenceRef[];
  remediation?: string;
  references?: string[];
  techniques?: string[];
  safety?: string;
  poc_template?: string | null;
  cvss?: string;
  tags?: string[];
}

export interface Endpoint {
  name?: string;
  protocol?: string;
  host?: string;
  port?: number;
  path?: string;
  tls?: boolean;
  note?: string;
  source?: string;
}

export interface DeviceProfile {
  id: string;
  name: string;
  vendor?: string;
  model?: string;
  category?: string;
  firmware?: string;
  hosts?: string[];
  endpoints?: Endpoint[];
  ble?: Record<string, unknown>;
  dds?: Record<string, unknown>;
  mqtt?: Record<string, unknown>;
  app?: Record<string, unknown>;
  cloud?: Record<string, unknown>;
  credentials?: Record<string, unknown>[];
  notes?: string[];
  source?: Record<string, unknown>;
  created_at?: string;
}

export interface AnalysisDetail {
  id: string;
  dir?: string;
  profile_path?: string;
  summary?: {
    apk?: string;
    sha256?: string;
    size?: number;
    package?: string;
    version?: string;
    vendor?: string;
    model?: string;
    category?: string;
    frameworks?: string[];
    endpoints?: number;
    cloud_endpoints?: number;
    urls?: number;
    secrets?: number;
    ble_uuids?: number;
    observations?: number;
    stats?: Record<string, number>;
    warnings?: string[];
  };
  profile?: DeviceProfile;
  observations?: AnalysisObservation[];
  evidence_count?: number;
}

export interface ProfileSummary {
  path: string;
  id?: string;
  name?: string;
  category?: string;
  vendor?: string;
  endpoints?: number;
  error?: string;
}

export interface PackCheck {
  id: string;
  title: string;
  severity: string;
  safety: string;
  adapter?: string;
  description?: string;
  remediation?: string;
  poc?: string | null;
}

export interface Pack {
  id: string;
  name: string;
  version?: string;
  description?: string;
  applies_to?: string[];
  checks?: PackCheck[];
}

export interface CampaignForm {
  mock: boolean;
  profile_path: string;
  target: string;
  safety: string;
  verify_pocs: boolean;
  allow_intrusive: boolean;
  packs: string[];
}

export interface StartCampaignResult {
  job_id: string;
  run_dir?: string;
  status?: string;
}
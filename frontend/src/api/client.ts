const API_BASE = '/api/v1'

async function request<T>(path: string, options?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, {
    headers: { 'Content-Type': 'application/json', ...(options?.headers || {}) },
    ...options,
  })
  if (!res.ok) {
    const text = await res.text()
    throw new Error(text || `HTTP ${res.status}`)
  }
  return res.json()
}

export const api = {
  getOverview: () => request<any>('/overview'),
  getEvents: (params: Record<string, string | boolean | number | undefined> = {}) => {
    const qs = new URLSearchParams()
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== '' && v !== false) qs.set(k, String(v))
    })
    return request<any>(`/events?${qs.toString()}`)
  },
  ingestTelemetry: (body: any) =>
    request<any>('/ingest', { method: 'POST', body: JSON.stringify(body) }),
  loadDemo: (reset = false) =>
    request<any>(`/demo/load?reset=${reset}`, { method: 'POST' }),
  getAlerts: (params: Record<string, string | undefined> = {}) => {
    const qs = new URLSearchParams()
    Object.entries(params).forEach(([k, v]) => {
      if (v) qs.set(k, v)
    })
    return request<any>(`/alerts?${qs.toString()}`)
  },
  updateAlertStatus: (alertId: number, status: string) =>
    request<any>(`/alerts/${alertId}/status`, {
      method: 'PATCH',
      body: JSON.stringify({ status }),
    }),
  getGraph: (onlyAlertLinked = true, caseId?: number) => {
    const qs = new URLSearchParams({ only_alert_linked: String(onlyAlertLinked) })
    if (caseId) qs.set('case_id', String(caseId))
    return request<any>(`/graph?${qs.toString()}`)
  },
  getNodeEvidence: (eventIds: number[]) =>
    request<any>(`/graph/node-evidence?event_ids=${eventIds.join(',')}`),
  getMitreCoverage: () => request<any>('/mitre/coverage'),
  getMitreNavigatorLayer: () => request<any>('/mitre/navigator-layer'),
  getIndicators: (type?: string) =>
    request<any>(`/threat-intel/indicators${type ? `?indicator_type=${type}` : ''}`),
  createIndicator: (body: any) =>
    request<any>('/threat-intel/indicators', { method: 'POST', body: JSON.stringify(body) }),
  importStix: (bundle: any, sourceName = 'STIX 2.1 Bundle Import') =>
    request<any>('/threat-intel/stix-import', {
      method: 'POST',
      body: JSON.stringify({ bundle, source_name: sourceName }),
    }),
  getCases: (status?: string) =>
    request<any>(`/cases${status ? `?status=${encodeURIComponent(status)}` : ''}`),
  createCase: (body: any) =>
    request<any>('/cases', { method: 'POST', body: JSON.stringify(body) }),
  updateCase: (caseId: number, body: any) =>
    request<any>(`/cases/${caseId}`, { method: 'PATCH', body: JSON.stringify(body) }),
  addCaseNote: (caseId: number, author: string, content: string) =>
    request<any>(`/cases/${caseId}/notes`, {
      method: 'POST',
      body: JSON.stringify({ author, content }),
    }),
  getCaseReport: (caseId: number) => request<any>(`/cases/${caseId}/report`),
  getRules: () => request<any>('/rules'),
  testRule: (ruleYaml: string, sampleEvents: any[]) =>
    request<any>('/rules/test', {
      method: 'POST',
      body: JSON.stringify({ rule_yaml: ruleYaml, sample_events: sampleEvents }),
    }),
  getRulesBenchmark: () => request<any>('/rules/benchmark'),
  getMlAnomalies: (onlyAnomalous = false) =>
    request<any>(`/ml/anomalies?only_anomalous=${onlyAnomalous}`),
  runMl: (contamination = 0.05, windowMinutes = 15) =>
    request<any>(`/ml/run?contamination=${contamination}&window_minutes=${windowMinutes}`, {
      method: 'POST',
    }),
  getSystemStatus: () => request<any>('/system/status'),
  runDetection: () => request<any>('/system/run-detection', { method: 'POST' }),
}

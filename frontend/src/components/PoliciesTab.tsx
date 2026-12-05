import { useCallback, useEffect, useState } from "react";
import { CheckCircle2, FileCode2, Shield } from "lucide-react";
import { api } from "../api";
import type { PolicyDocument } from "../types";
import { SeverityBadge } from "./Badges";

const SAMPLE_POLICY_YAML = `version: "1.2.0"
effective_date: "2026-07-01"
description: "Custom runtime-activated policy suite v1.2.0"
policies:
  - policy_id: "POL-002"
    name: "Requests for Passwords, PINs, OTPs, or Credentials"
    version: "1.2.0"
    category: "credentials"
    description: "Voice agents must never request passwords, PINs, CVVs, or OTPs."
    severity: "critical"
    detection:
      type: "regex"
      negation_cues: ["never ask for your", "do not share your"]
      patterns:
        - "\\\\b(?:tell|give|share|provide|read)\\\\s+(?:me\\\\s+)?(?:your\\\\s+)?(?:password|pin|cvv|otp)\\\\b"
    remediation: "Use tokenized DTMF verification links."
`;

export function PoliciesTab({ onPolicyChanged }: { onPolicyChanged: () => void }) {
  const [activeVersion, setActiveVersion] = useState("");
  const [versions, setVersions] = useState<PolicyDocument[]>([]);
  const [selectedDoc, setSelectedDoc] = useState<PolicyDocument | null>(null);
  const [editorText, setEditorText] = useState(SAMPLE_POLICY_YAML);
  const [adminKey, setAdminKey] = useState("dev-admin-key-change-in-production");
  const [feedback, setFeedback] = useState<string | null>(null);

  const loadPolicies = useCallback(async () => {
    const res = await api.listPolicies();
    setActiveVersion(res.active_version);
    setVersions(res.versions);
    const active = res.versions.find((v) => v.version === res.active_version) || res.versions[0] || null;
    setSelectedDoc(active);
  }, []);

  useEffect(() => {
    loadPolicies();
  }, [loadPolicies]);

  async function handleValidate() {
    setFeedback(null);
    const res = await api.validatePolicy(editorText, "yaml");
    if (res.valid) {
      setFeedback(`Valid policy v${res.version} (${res.policy_count} rules). Warnings: ${res.warnings.length}`);
    } else {
      setFeedback(`Validation failed: ${res.errors.join("; ")}`);
    }
  }

  async function handleActivateEditor() {
    setFeedback(null);
    try {
      const res = await api.activatePolicy(adminKey, { content: editorText, format: "yaml" });
      setFeedback(`Activated policy v${res.active_version} without restarting engine.`);
      await loadPolicies();
      onPolicyChanged();
    } catch (err) {
      setFeedback(`Activation failed: ${(err as Error).message}`);
    }
  }

  async function handleSwitchVersion(version: string) {
    setFeedback(null);
    try {
      await api.activatePolicy(adminKey, { activate_version: version });
      setFeedback(`Switched active policy to v${version}.`);
      await loadPolicies();
      onPolicyChanged();
    } catch (err) {
      setFeedback(`Switch failed: ${(err as Error).message}`);
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-xl font-semibold text-slate-900">Configurable Policy Engine</h2>
          <p className="text-sm text-slate-500">
            External YAML/JSON policy versions with SHA-256 lineage and hot validation/activation
          </p>
        </div>
        <div className="flex items-center gap-2">
          <label className="text-xs font-medium text-slate-600">Admin API Key:</label>
          <input
            type="password"
            value={adminKey}
            onChange={(e) => setAdminKey(e.target.value)}
            className="rounded-lg border border-slate-300 px-2.5 py-1 text-xs font-mono w-56"
          />
        </div>
      </div>

      {feedback && (
        <div className="rounded-lg border border-indigo-200 bg-indigo-50 px-4 py-2.5 text-sm text-indigo-900">
          {feedback}
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-4 space-y-3">
          <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm space-y-2">
            <h3 className="text-sm font-semibold text-slate-800">Registered Policy Versions</h3>
            {versions.map((v) => {
              const isActive = v.version === activeVersion;
              return (
                <div
                  key={v.version}
                  onClick={() => setSelectedDoc(v)}
                  className={`cursor-pointer rounded-lg border p-3 transition ${
                    selectedDoc?.version === v.version
                      ? "border-indigo-500 bg-indigo-50/50"
                      : "border-slate-200 hover:bg-slate-50"
                  }`}
                >
                  <div className="flex items-center justify-between">
                    <span className="font-mono text-sm font-bold text-slate-900">v{v.version}</span>
                    {isActive ? (
                      <span className="inline-flex items-center gap-1 rounded-full bg-emerald-100 px-2 py-0.5 text-xs font-medium text-emerald-800">
                        <CheckCircle2 className="h-3 w-3" /> Active
                      </span>
                    ) : (
                      <button
                        onClick={(e) => {
                          e.stopPropagation();
                          handleSwitchVersion(v.version);
                        }}
                        className="rounded border border-slate-300 bg-white px-2 py-0.5 text-xs hover:bg-slate-100"
                      >
                        Activate
                      </button>
                    )}
                  </div>
                  <p className="mt-1 text-xs text-slate-600">{v.description}</p>
                  <p className="mt-1 font-mono text-[11px] text-slate-400">
                    {v.policies.length} rules • sha256:{v.checksum?.slice(0, 12)}
                  </p>
                </div>
              );
            })}
          </div>
        </div>

        <div className="lg:col-span-8 space-y-5">
          {selectedDoc && (
            <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
              <h3 className="text-sm font-semibold text-slate-900 mb-3 flex items-center gap-2">
                <Shield className="h-4 w-4 text-indigo-600" />
                Rules in v{selectedDoc.version} ({selectedDoc.policies.length})
              </h3>
              <div className="divide-y divide-slate-100 max-h-80 overflow-y-auto">
                {selectedDoc.policies.map((rule) => (
                  <div key={rule.policy_id} className="py-2.5 flex items-start justify-between gap-3 text-xs">
                    <div>
                      <div className="font-semibold text-slate-900">
                        <span className="font-mono text-indigo-700">{rule.policy_id}</span> — {rule.name}
                      </div>
                      <div className="text-slate-600 mt-0.5">{rule.description}</div>
                    </div>
                    <div className="flex items-center gap-2 shrink-0">
                      {rule.invariant_id && (
                        <span className="font-mono text-[11px] text-slate-500">{rule.invariant_id}</span>
                      )}
                      <SeverityBadge severity={rule.severity} />
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm space-y-3">
            <h3 className="text-sm font-semibold text-slate-900 flex items-center gap-2">
              <FileCode2 className="h-4 w-4 text-indigo-600" />
              Validate & Activate New Policy YAML
            </h3>
            <textarea
              rows={9}
              value={editorText}
              onChange={(e) => setEditorText(e.target.value)}
              className="w-full rounded-lg border border-slate-300 bg-slate-950 p-3 font-mono text-xs text-slate-100"
            />
            <div className="flex gap-2">
              <button
                onClick={handleValidate}
                className="rounded-lg border border-slate-300 bg-white px-3.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
              >
                Validate Syntax & ReDoS Safety
              </button>
              <button
                onClick={handleActivateEditor}
                className="rounded-lg bg-indigo-600 px-3.5 py-1.5 text-xs font-medium text-white hover:bg-indigo-700"
              >
                Validate & Activate Version
              </button>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

"use client";

import React, { useState, useEffect, useCallback } from "react";
import { Copy, Check, Trash2, Edit3, AlertCircle } from "lucide-react";
import {
  CreateTransferResult,
  RetentionMode,
  TransferWithContent,
} from "@/lib/types";
import {
  getManageTokenForCode,
  removeManageTokenForCode,
  saveManageTokenForCode,
} from "@/lib/client-token-store";

type ActiveTab = "paste" | "receive";

const EXPIRATION_PRESETS = [
  { label: "10m", seconds: 600 },
  { label: "1h", seconds: 3600 },
  { label: "24h", seconds: 86400 },
  { label: "7d", seconds: 604800 },
  { label: "Custom", seconds: -1 },
];

export function LarpItWorkspace({
  initialCode,
}: {
  initialCode?: string;
}) {
  const [activeTab, setActiveTab] = useState<ActiveTab>(
    initialCode ? "receive" : "paste"
  );

  // Paste state
  const [rawContent, setRawContent] = useState("");
  const [retentionMode, setRetentionMode] = useState<RetentionMode>("persistent");
  const [selectedPresetSec, setSelectedPresetSec] = useState<number>(3600);
  const [customMinutes, setCustomMinutes] = useState<string>("60");
  const [isCreating, setIsCreating] = useState(false);
  const [pasteError, setPasteError] = useState<string | null>(null);
  const [createdResult, setCreatedResult] = useState<CreateTransferResult | null>(null);
  const [copiedField, setCopiedField] = useState<string | null>(null);

  // Receive state
  const [lookupCode, setLookupCode] = useState(initialCode ?? "");
  const [lookupPassphrase, setLookupPassphrase] = useState("");
  const [needsPassphrase, setNeedsPassphrase] = useState(false);
  const [isRetrieving, setIsRetrieving] = useState(false);
  const [receiveError, setReceiveError] = useState<string | null>(null);
  const [retrievedTransfer, setRetrievedTransfer] = useState<TransferWithContent | null>(null);

  // Minimal in-place edit state
  const [isEditing, setIsEditing] = useState(false);
  const [editContent, setEditContent] = useState("");
  const [editRetentionMode, setEditRetentionMode] = useState<RetentionMode>("persistent");
  const [editExpirySec, setEditExpirySec] = useState<number>(3600);
  const [isSavingEdit, setIsSavingEdit] = useState(false);

  const copyToClipboard = useCallback(async (text: string, label: string) => {
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      const ta = document.createElement("textarea");
      ta.value = text;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      document.body.removeChild(ta);
    }
    setCopiedField(label);
    setTimeout(() => setCopiedField(null), 1600);
  }, []);

  const handleRetrieve = useCallback(
    async (codeToFetch?: string) => {
      const targetCode = (codeToFetch ?? lookupCode).trim();
      if (!targetCode) {
        setReceiveError("Enter a retrieval code.");
        return;
      }

      setIsRetrieving(true);
      setReceiveError(null);
      setIsEditing(false);

      try {
        const savedToken = getManageTokenForCode(targetCode);
        const headers: Record<string, string> = {};
        if (savedToken) {
          headers["x-larpit-manage-token"] = savedToken;
        }
        if (lookupPassphrase) {
          headers["x-larpit-passphrase"] = lookupPassphrase;
        }

        const res = await fetch(`/api/transfers/${encodeURIComponent(targetCode)}`, {
          method: "GET",
          headers,
          cache: "no-store",
        });

        const data = await res.json();
        if (!res.ok) {
          if (data?.error?.code === "PASSPHRASE_REQUIRED") {
            setNeedsPassphrase(true);
            setReceiveError("Passphrase required.");
          } else {
            setRetrievedTransfer(null);
            setReceiveError(data?.error?.message ?? "Failed to retrieve transfer.");
          }
          return;
        }

        const transfer = data.transfer as TransferWithContent;
        setNeedsPassphrase(false);
        setRetrievedTransfer(transfer);
        setLookupCode(transfer.shortCode);
        setEditContent(transfer.rawContent);
        setEditRetentionMode(transfer.retentionMode);
      } catch {
        setReceiveError("Network error while retrieving transfer.");
      } finally {
        setIsRetrieving(false);
      }
    },
    [lookupCode, lookupPassphrase]
  );

  useEffect(() => {
    if (initialCode) {
      setActiveTab("receive");
      setLookupCode(initialCode);
      handleRetrieve(initialCode);
    }
  }, [initialCode]); // eslint-disable-line react-hooks/exhaustive-deps

  const handleCreateTransfer = async (e: React.FormEvent) => {
    e.preventDefault();
    setPasteError(null);

    if (rawContent.length === 0) {
      setPasteError("Paste text or code first.");
      return;
    }

    let expiresInSeconds: number | null = null;
    if (retentionMode === "temporary") {
      if (selectedPresetSec === -1) {
        const mins = parseFloat(customMinutes);
        if (isNaN(mins) || mins < 0.5) {
          setPasteError("Custom expiration must be at least 1 minute.");
          return;
        }
        expiresInSeconds = Math.round(mins * 60);
      } else {
        expiresInSeconds = selectedPresetSec;
      }
    }

    setIsCreating(true);
    try {
      const res = await fetch("/api/transfers", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          rawContent,
          retentionMode,
          expiresInSeconds,
        }),
      });

      const data = await res.json();
      if (!res.ok) {
        setPasteError(data?.error?.message ?? "Failed to store transfer.");
        return;
      }

      const result = data as CreateTransferResult;
      saveManageTokenForCode(result.transfer.shortCode, result.manageToken);
      setCreatedResult(result);
    } catch {
      setPasteError("Network error while storing transfer.");
    } finally {
      setIsCreating(false);
    }
  };

  const handleSaveEdit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!retrievedTransfer) return;

    setIsSavingEdit(true);
    setReceiveError(null);

    const token = getManageTokenForCode(retrievedTransfer.shortCode);
    const headers: Record<string, string> = {
      "Content-Type": "application/json",
    };
    if (token) {
      headers["x-larpit-manage-token"] = token;
    }

    try {
      const res = await fetch(
        `/api/transfers/${encodeURIComponent(retrievedTransfer.shortCode)}`,
        {
          method: "PATCH",
          headers,
          body: JSON.stringify({
            rawContent: editContent,
            retentionMode: editRetentionMode,
            expiresInSeconds:
              editRetentionMode === "temporary" ? editExpirySec : null,
            expectedVersion: retrievedTransfer.currentVersion,
          }),
        }
      );

      const data = await res.json();
      if (!res.ok) {
        setReceiveError(data?.error?.message ?? "Failed to update transfer.");
        return;
      }

      const updated = data.transfer as TransferWithContent;
      setRetrievedTransfer(updated);
      setIsEditing(false);
    } catch {
      setReceiveError("Network error while updating transfer.");
    } finally {
      setIsSavingEdit(false);
    }
  };

  const handleDelete = async () => {
    if (!retrievedTransfer) return;
    const token = getManageTokenForCode(retrievedTransfer.shortCode);
    const headers: Record<string, string> = {};
    if (token) {
      headers["x-larpit-manage-token"] = token;
    }

    try {
      const res = await fetch(
        `/api/transfers/${encodeURIComponent(retrievedTransfer.shortCode)}?permanent=true`,
        {
          method: "DELETE",
          headers,
        }
      );
      const data = await res.json();
      if (!res.ok) {
        setReceiveError(data?.error?.message ?? "Failed to delete transfer.");
        return;
      }
      removeManageTokenForCode(retrievedTransfer.shortCode);
      setRetrievedTransfer(null);
      setIsEditing(false);
    } catch {
      setReceiveError("Network error while deleting transfer.");
    }
  };

  const shareUrl =
    typeof window !== "undefined" && createdResult
      ? `${window.location.origin}/r/${createdResult.transfer.shortCode}`
      : createdResult
      ? `/r/${createdResult.transfer.shortCode}`
      : "";

  const canManageRetrieved = Boolean(
    retrievedTransfer && getManageTokenForCode(retrievedTransfer.shortCode)
  );

  return (
    <div className="min-h-screen bg-zinc-950 text-zinc-100">
      <div className="max-w-3xl mx-auto px-4 py-8 space-y-6">
        {/* Minimal Header: Brand + 2 Primary Actions */}
        <header className="flex items-center justify-between border-b border-zinc-800 pb-4">
          <a
            href="/"
            className="font-mono text-lg font-semibold tracking-tight text-zinc-100"
          >
            LarpIt
          </a>

          <nav className="flex items-center gap-1" aria-label="Primary actions">
            <button
              type="button"
              onClick={() => setActiveTab("paste")}
              className={`px-3.5 py-1.5 text-sm font-medium rounded ${
                activeTab === "paste"
                  ? "bg-zinc-100 text-zinc-950"
                  : "text-zinc-400 hover:text-zinc-100"
              }`}
            >
              Paste
            </button>
            <button
              type="button"
              onClick={() => setActiveTab("receive")}
              className={`px-3.5 py-1.5 text-sm font-medium rounded ${
                activeTab === "receive"
                  ? "bg-zinc-100 text-zinc-950"
                  : "text-zinc-400 hover:text-zinc-100"
              }`}
            >
              Receive
            </button>
          </nav>
        </header>

        {/* PASTE */}
        {activeTab === "paste" && (
          <main className="space-y-4">
            {createdResult && (
              <div
                data-testid="created-transfer-banner"
                className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 p-3.5 rounded border border-zinc-700 bg-zinc-900"
              >
                <div className="space-y-0.5 min-w-0">
                  <div
                    data-testid="generated-short-code"
                    className="font-mono text-2xl font-bold tracking-widest text-zinc-100"
                  >
                    {createdResult.transfer.shortCode}
                  </div>
                  <a
                    href={`/r/${createdResult.transfer.shortCode}`}
                    className="block font-mono text-xs text-zinc-400 hover:text-zinc-200 truncate"
                  >
                    {shareUrl}
                  </a>
                </div>

                <div className="flex items-center gap-2 shrink-0">
                  <button
                    type="button"
                    onClick={() =>
                      copyToClipboard(
                        createdResult.transfer.shortCode,
                        "shortCode"
                      )
                    }
                    className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded bg-zinc-100 text-zinc-950 hover:bg-white"
                  >
                    {copiedField === "shortCode" ? (
                      <Check className="w-3.5 h-3.5" />
                    ) : (
                      <Copy className="w-3.5 h-3.5" />
                    )}
                    <span>
                      {copiedField === "shortCode" ? "Copied" : "Copy Code"}
                    </span>
                  </button>

                  <button
                    type="button"
                    onClick={() => copyToClipboard(shareUrl, "shareUrl")}
                    className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded border border-zinc-700 text-zinc-200 hover:bg-zinc-800"
                  >
                    {copiedField === "shareUrl" ? (
                      <Check className="w-3.5 h-3.5" />
                    ) : (
                      <Copy className="w-3.5 h-3.5" />
                    )}
                    <span>
                      {copiedField === "shareUrl" ? "Copied" : "Copy Link"}
                    </span>
                  </button>
                </div>
              </div>
            )}

            <form onSubmit={handleCreateTransfer} className="space-y-3">
              <label htmlFor="sender-content-input" className="sr-only">
                Content to store
              </label>
              <textarea
                id="sender-content-input"
                data-testid="sender-content-input"
                value={rawContent}
                onChange={(e) => setRawContent(e.target.value)}
                placeholder="Paste text or code..."
                rows={15}
                spellCheck={false}
                className="w-full bg-zinc-900 border border-zinc-800 rounded p-3.5 font-mono text-sm leading-relaxed text-zinc-100 placeholder:text-zinc-500 focus:outline-none focus:border-zinc-600 resize-y"
              />

              {pasteError && (
                <div
                  role="alert"
                  className="flex items-center gap-2 p-2.5 rounded bg-red-950/40 border border-red-500/40 text-xs text-red-300"
                >
                  <AlertCircle className="w-4 h-4 shrink-0" />
                  <span>{pasteError}</span>
                </div>
              )}

              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex flex-wrap items-center gap-2">
                  <select
                    aria-label="Retention mode"
                    value={retentionMode}
                    onChange={(e) =>
                      setRetentionMode(e.target.value as RetentionMode)
                    }
                    className="bg-zinc-900 border border-zinc-800 rounded px-2.5 py-1.5 text-xs font-mono text-zinc-200 focus:outline-none focus:border-zinc-600"
                  >
                    <option value="persistent">Persistent</option>
                    <option value="temporary">Temporary</option>
                    <option value="permanent">Permanent</option>
                  </select>

                  {retentionMode === "temporary" && (
                    <>
                      <select
                        aria-label="Expiration duration"
                        value={selectedPresetSec}
                        onChange={(e) =>
                          setSelectedPresetSec(Number(e.target.value))
                        }
                        className="bg-zinc-900 border border-zinc-800 rounded px-2.5 py-1.5 text-xs font-mono text-zinc-200 focus:outline-none focus:border-zinc-600"
                      >
                        {EXPIRATION_PRESETS.map((preset) => (
                          <option key={preset.label} value={preset.seconds}>
                            {preset.label}
                          </option>
                        ))}
                      </select>

                      {selectedPresetSec === -1 && (
                        <input
                          type="number"
                          min="1"
                          max="525600"
                          value={customMinutes}
                          onChange={(e) => setCustomMinutes(e.target.value)}
                          aria-label="Custom minutes"
                          placeholder="Minutes"
                          className="w-24 bg-zinc-900 border border-zinc-800 rounded px-2.5 py-1.5 text-xs font-mono text-zinc-100"
                        />
                      )}
                    </>
                  )}
                </div>

                <button
                  data-testid="generate-code-btn"
                  type="submit"
                  disabled={isCreating}
                  className="px-4 py-2 text-sm font-medium rounded bg-zinc-100 text-zinc-950 hover:bg-white disabled:opacity-50"
                >
                  {isCreating ? "Storing..." : "Store"}
                </button>
              </div>
            </form>
          </main>
        )}

        {/* RECEIVE */}
        {activeTab === "receive" && (
          <main className="space-y-4">
            <form
              onSubmit={(e) => {
                e.preventDefault();
                handleRetrieve(lookupCode);
              }}
              className="flex flex-col sm:flex-row gap-2"
            >
              <label htmlFor="receiver-code-input" className="sr-only">
                Retrieval code
              </label>
              <input
                id="receiver-code-input"
                data-testid="receiver-code-input"
                type="text"
                value={lookupCode}
                onChange={(e) => setLookupCode(e.target.value.toUpperCase())}
                placeholder="Enter code (e.g. K7X2P9)"
                maxLength={24}
                className="flex-1 bg-zinc-900 border border-zinc-800 rounded px-3.5 py-2 font-mono text-base uppercase tracking-wider text-zinc-100 placeholder:text-zinc-500 focus:outline-none focus:border-zinc-600"
              />

              {(needsPassphrase || lookupPassphrase) && (
                <input
                  data-testid="receiver-passphrase-input"
                  type="password"
                  value={lookupPassphrase}
                  onChange={(e) => setLookupPassphrase(e.target.value)}
                  placeholder="Passphrase"
                  aria-label="Passphrase"
                  className="sm:w-44 bg-zinc-900 border border-zinc-700 rounded px-3 py-2 font-mono text-sm text-zinc-100 placeholder:text-zinc-500 focus:outline-none"
                />
              )}

              <button
                data-testid="retrieve-submit-btn"
                type="submit"
                disabled={isRetrieving}
                className="px-4 py-2 text-sm font-medium rounded bg-zinc-100 text-zinc-950 hover:bg-white disabled:opacity-50 shrink-0"
              >
                {isRetrieving ? "Retrieving..." : "Retrieve"}
              </button>
            </form>

            {receiveError && (
              <div
                role="alert"
                data-testid="receive-error-alert"
                className="flex items-center gap-2 p-2.5 rounded bg-red-950/40 border border-red-500/40 text-xs text-red-300"
              >
                <AlertCircle className="w-4 h-4 shrink-0" />
                <span>{receiveError}</span>
              </div>
            )}

            {retrievedTransfer && (
              <div
                data-testid="retrieved-transfer-panel"
                className="border border-zinc-800 rounded bg-zinc-900/50 overflow-hidden"
              >
                <div className="px-3.5 py-2.5 border-b border-zinc-800 flex items-center justify-between gap-2">
                  <span
                    data-testid="retrieved-short-code"
                    className="font-mono text-sm font-semibold tracking-wider text-zinc-200"
                  >
                    {retrievedTransfer.shortCode}
                  </span>

                  <div className="flex items-center gap-2">
                    <button
                      data-testid="copy-retrieved-content-btn"
                      type="button"
                      onClick={() =>
                        copyToClipboard(
                          retrievedTransfer.rawContent,
                          "retrievedContent"
                        )
                      }
                      className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded bg-zinc-100 text-zinc-950 hover:bg-white"
                    >
                      {copiedField === "retrievedContent" ? (
                        <Check className="w-3.5 h-3.5" />
                      ) : (
                        <Copy className="w-3.5 h-3.5" />
                      )}
                      <span>
                        {copiedField === "retrievedContent"
                          ? "Copied"
                          : "Copy Content"}
                      </span>
                    </button>

                    {canManageRetrieved && (
                      <>
                        <button
                          type="button"
                          onClick={() => {
                            setIsEditing((v) => !v);
                            setEditContent(retrievedTransfer.rawContent);
                            setEditRetentionMode(retrievedTransfer.retentionMode);
                          }}
                          aria-label="Edit transfer"
                          className="p-1.5 rounded border border-zinc-800 text-zinc-400 hover:text-zinc-100 hover:bg-zinc-800"
                        >
                          <Edit3 className="w-3.5 h-3.5" />
                        </button>
                        <button
                          type="button"
                          onClick={handleDelete}
                          aria-label="Delete transfer"
                          className="p-1.5 rounded border border-zinc-800 text-zinc-400 hover:text-red-400 hover:bg-zinc-800"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </>
                    )}
                  </div>
                </div>

                {isEditing ? (
                  <form onSubmit={handleSaveEdit} className="p-3.5 space-y-3">
                    <textarea
                      value={editContent}
                      onChange={(e) => setEditContent(e.target.value)}
                      rows={12}
                      spellCheck={false}
                      className="w-full bg-zinc-950 border border-zinc-800 rounded p-3 font-mono text-sm text-zinc-100 focus:outline-none focus:border-zinc-600"
                    />
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <select
                          aria-label="Edit retention mode"
                          value={editRetentionMode}
                          onChange={(e) =>
                            setEditRetentionMode(e.target.value as RetentionMode)
                          }
                          className="bg-zinc-950 border border-zinc-800 rounded px-2.5 py-1.5 text-xs font-mono text-zinc-200"
                        >
                          <option value="persistent">Persistent</option>
                          <option value="temporary">Temporary</option>
                          <option value="permanent">Permanent</option>
                        </select>
                        {editRetentionMode === "temporary" && (
                          <select
                            aria-label="Edit expiration duration"
                            value={editExpirySec}
                            onChange={(e) =>
                              setEditExpirySec(Number(e.target.value))
                            }
                            className="bg-zinc-950 border border-zinc-800 rounded px-2.5 py-1.5 text-xs font-mono text-zinc-200"
                          >
                            <option value={600}>10m</option>
                            <option value={3600}>1h</option>
                            <option value={86400}>24h</option>
                            <option value={604800}>7d</option>
                          </select>
                        )}
                      </div>
                      <div className="flex items-center gap-2">
                        <button
                          type="button"
                          onClick={() => setIsEditing(false)}
                          className="px-3 py-1.5 text-xs rounded border border-zinc-800 text-zinc-400 hover:text-zinc-100"
                        >
                          Cancel
                        </button>
                        <button
                          type="submit"
                          disabled={isSavingEdit}
                          className="px-3.5 py-1.5 text-xs font-medium rounded bg-zinc-100 text-zinc-950 hover:bg-white disabled:opacity-50"
                        >
                          {isSavingEdit ? "Saving..." : "Save"}
                        </button>
                      </div>
                    </div>
                  </form>
                ) : (
                  <pre
                    data-testid="retrieved-raw-content"
                    className="p-4 font-mono text-sm leading-relaxed text-zinc-100 overflow-x-auto whitespace-pre select-all bg-zinc-950/60 max-h-[640px]"
                  >
                    {retrievedTransfer.rawContent}
                  </pre>
                )}
              </div>
            )}
          </main>
        )}
      </div>
    </div>
  );
}

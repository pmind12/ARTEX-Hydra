"use client";

import * as React from "react";

import { PlusIcon, TrashIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Empty, EmptyDescription, EmptyHeader, EmptyTitle } from "@/components/ui/empty";
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { t, intlLocale } from "@/i18n";
import { api } from "@/lib/api";
import type { Loot, LootKind } from "@/lib/types";
import { setVisibleInterval } from "@/lib/polling";

const KINDS: LootKind[] = ["credential", "api_key", "token", "secret", "other"];

function kindLabel(k: LootKind): string {
  switch (k) {
    case "credential":
      return t("Credential");
    case "api_key":
      return t("API key");
    case "token":
      return t("Token");
    case "secret":
      return t("Secret");
    default:
      return t("Other");
  }
}

function fmtTime(ts: string) {
  return new Date(ts).toLocaleString(intlLocale, {
    year: "2-digit",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });
}

// Treasure Chest: the global, cross-run loot store. Secrets are masked by the
// API; a per-row Reveal fetches the plaintext on demand. The agent fills this
// via its save_loot tool; operators can also add items by hand.
export default function LootPage() {
  const [items, setItems] = React.useState<Loot[] | null>(null);
  const [error, setError] = React.useState("");
  const [filter, setFilter] = React.useState<string>("");
  const [revealed, setRevealed] = React.useState<Record<number, string>>({});

  const [kind, setKind] = React.useState<LootKind>("credential");
  const [label, setLabel] = React.useState("");
  const [value, setValue] = React.useState("");
  const [username, setUsername] = React.useState("");
  const [location, setLocation] = React.useState("");
  const [note, setNote] = React.useState("");
  const [adding, setAdding] = React.useState(false);
  const [scanning, setScanning] = React.useState(false);
  const [scanResult, setScanResult] = React.useState("");

  const load = React.useCallback(() => {
    api
      .loot(filter ? { kind: filter } : undefined)
      .then((r) => {
        setItems(r);
        setError("");
      })
      .catch((e) => setError((e as Error).message));
  }, [filter]);

  React.useEffect(() => {
    load();
    // Agent runs can harvest loot mid-engagement; a light poll keeps it current.
    const stopPolling = setVisibleInterval(load, 15000);
    return stopPolling;
  }, [load]);

  async function reveal(id: number) {
    if (revealed[id] !== undefined) {
      setRevealed((prev) => {
        const next = { ...prev };
        delete next[id];
        return next;
      });
      return;
    }
    try {
      const v = await api.revealLoot(id);
      setRevealed((prev) => ({ ...prev, [id]: v }));
    } catch (e) {
      setError((e as Error).message);
    }
  }

  async function add() {
    if (!label.trim() || !value.trim()) return;
    setAdding(true);
    try {
      await api.addLoot({
        kind,
        label: label.trim(),
        value: value.trim(),
        username: username.trim() || undefined,
        location: location.trim() || undefined,
        note: note.trim() || undefined,
      });
      setLabel("");
      setValue("");
      setUsername("");
      setLocation("");
      setNote("");
      load();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setAdding(false);
    }
  }

  async function backfill() {
    setScanning(true);
    setScanResult("");
    try {
      const r = await api.backfillLoot();
      setScanResult(t("Scanned {0} findings, {1} secrets in the chest.").replace("{0}", String(r.findings_scanned)).replace("{1}", String(r.loot_items)));
      load();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setScanning(false);
    }
  }

  async function remove(id: number) {
    try {
      await api.deleteLoot(id);
      load();
    } catch (e) {
      setError((e as Error).message);
    }
  }

  const selectClass =
    "border-input bg-background h-9 rounded-md border px-2 text-sm";

  return (
    <div className="flex flex-col gap-4 p-4">
      <Card>
        <CardHeader>
          <CardTitle>{t("Treasure Chest")}</CardTitle>
          <CardDescription>
            {t("Secrets harvested across every run — credentials, API keys, tokens and other secrets — each tied back to where it was found. Values are hidden; reveal one at a time.")}
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-4">
          {error ? <p className="text-destructive text-sm">{error}</p> : null}

          <div className="flex flex-wrap items-center gap-2">
            <label className="text-muted-foreground text-sm">{t("Filter")}</label>
            <select className={selectClass} value={filter} onChange={(e) => setFilter(e.target.value)}>
              <option value="">{t("All kinds")}</option>
              {KINDS.map((k) => (
                <option key={k} value={k}>
                  {kindLabel(k)}
                </option>
              ))}
            </select>
            <Button className="ml-auto" size="sm" variant="outline" disabled={scanning} onClick={backfill}>
              {scanning ? t("Scanning…") : t("Scan existing findings")}
            </Button>
          </div>
          {scanResult ? <p className="text-muted-foreground text-sm">{scanResult}</p> : null}

          {items === null ? (
            <Skeleton className="h-24 w-full" />
          ) : items.length === 0 ? (
            <Empty>
              <EmptyHeader>
                <EmptyTitle>{t("The chest is empty")}</EmptyTitle>
                <EmptyDescription>
                  {t("Loot the agent harvests during a run lands here automatically. You can also add an item by hand below.")}
                </EmptyDescription>
              </EmptyHeader>
            </Empty>
          ) : (
            <div className="flex flex-col divide-y">
              {items.map((l) => (
                <div key={l.id} className="flex flex-wrap items-center gap-2 py-2.5">
                  <Badge variant="secondary">{kindLabel(l.kind)}</Badge>
                  <span className="text-sm font-medium">{l.label}</span>
                  {l.username ? <span className="text-muted-foreground text-sm">{l.username}</span> : null}
                  <Badge variant={l.source === "user" ? "outline" : "secondary"}>
                    {l.source === "user" ? t("added by you") : l.source === "auto" ? t("auto-harvested") : t("agent-found")}
                  </Badge>
                  <div className="ml-auto flex items-center gap-1">
                    <code className="max-w-60 truncate rounded bg-muted px-2 py-0.5 text-sm">
                      {revealed[l.id] !== undefined ? revealed[l.id] : "••••••••"}
                    </code>
                    <Button size="sm" variant="ghost" className="h-7" onClick={() => reveal(l.id)}>
                      {revealed[l.id] !== undefined ? t("Hide") : t("Reveal")}
                    </Button>
                    <Button size="icon" variant="ghost" className="size-7" aria-label={t("Delete loot")} onClick={() => remove(l.id)}>
                      <TrashIcon />
                    </Button>
                  </div>
                  <div className="text-muted-foreground flex w-full flex-wrap gap-3 text-xs">
                    {l.location ? <span>{t("where")}: {l.location}</span> : null}
                    {l.finding_id ? <span>{t("finding")} #{l.finding_id}</span> : null}
                    <span>{fmtTime(l.created_at)}</span>
                    {l.note ? <span>{l.note}</span> : null}
                  </div>
                </div>
              ))}
            </div>
          )}

          <div className="grid gap-2 sm:grid-cols-[auto_1fr_1fr_auto]">
            <select className={selectClass} value={kind} onChange={(e) => setKind(e.target.value as LootKind)}>
              {KINDS.map((k) => (
                <option key={k} value={k}>
                  {kindLabel(k)}
                </option>
              ))}
            </select>
            <Input placeholder={t("label (e.g. AWS access key)")} value={label} onChange={(e) => setLabel(e.target.value)} />
            <Input placeholder={t("value (the secret)")} value={value} onChange={(e) => setValue(e.target.value)} />
            <Button variant="outline" disabled={adding || !label.trim() || !value.trim()} onClick={add}>
              <PlusIcon /> {t("Add")}
            </Button>
            <Input placeholder={t("username (optional)")} value={username} onChange={(e) => setUsername(e.target.value)} />
            <Input placeholder={t("where found (optional)")} value={location} onChange={(e) => setLocation(e.target.value)} />
            <Input className="sm:col-span-2" placeholder={t("note (optional)")} value={note} onChange={(e) => setNote(e.target.value)} />
          </div>
        </CardContent>
      </Card>
    </div>
  );
}

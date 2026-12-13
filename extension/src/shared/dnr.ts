/** Builds declarativeNetRequest rules for known-bad hosts and URLs. These are
 * enforced by the browser before the request is sent, so they work even when
 * the PhishGuard server is unreachable. */

export interface BlockingEntry {
  kind: "host" | "url";
  value: string;
  include_subdomains?: boolean;
  source: string;
}

export interface BuiltRules {
  rules: chrome.declarativeNetRequest.Rule[];
  index: Record<number, BlockingEntry>;
  skipped: number;
}

export const RULE_ID_BASE = 1000;
export const MAX_RULES = 4500;
export const MAX_REGEX_RULES = 900;
const HOST_RE = /^(?=.{1,253}$)([a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?)(\.[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?)*\.?$|^\[[0-9a-f:.]+\]$|^\d{1,3}(\.\d{1,3}){3}$/;

function escapeRegex(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

export function buildRules(entries: BlockingEntry[], warningPath = "/warning.html"): BuiltRules {
  const rules: chrome.declarativeNetRequest.Rule[] = [];
  const index: Record<number, BlockingEntry> = {};
  let skipped = 0;
  let regexCount = 0;
  let id = RULE_ID_BASE;
  for (const e of entries) {
    if (rules.length >= MAX_RULES) {
      skipped++;
      continue;
    }
    const ruleId = id++;
    const redirect = { extensionPath: `${warningPath}?rule=${ruleId}` };
    let condition: chrome.declarativeNetRequest.RuleCondition | null = null;
    if (e.kind === "host") {
      const host = e.value.toLowerCase();
      if (!HOST_RE.test(host)) {
        skipped++;
        continue;
      }
      if (e.include_subdomains) {
        condition = { requestDomains: [host], resourceTypes: ["main_frame" as chrome.declarativeNetRequest.ResourceType] };
      } else {
        if (regexCount >= MAX_REGEX_RULES) {
          skipped++;
          continue;
        }
        regexCount++;
        condition = {
          regexFilter: `^https?://(?:[^/@]*@)?${escapeRegex(host)}(?::\\d+)?(?:[/?#]|$)`,
          isUrlFilterCaseSensitive: false,
          resourceTypes: ["main_frame" as chrome.declarativeNetRequest.ResourceType],
        };
      }
    } else {
      if (/[*^|]/.test(e.value) || !/^https?:\/\//i.test(e.value)) {
        skipped++;
        continue;
      }
      condition = { urlFilter: `|${e.value}|`, resourceTypes: ["main_frame" as chrome.declarativeNetRequest.ResourceType] };
    }
    rules.push({
      id: ruleId,
      priority: 1,
      action: { type: "redirect" as chrome.declarativeNetRequest.RuleActionType, redirect },
      condition,
    });
    index[ruleId] = e;
  }
  return { rules, index, skipped };
}

/** Local mirror of the rules, used to avoid double handling a navigation that
 * the browser is already redirecting to the warning page. */
export function matchesEntry(u: URL, e: BlockingEntry): boolean {
  const host = u.hostname.toLowerCase();
  if (e.kind === "host") {
    const h = e.value.toLowerCase();
    return host === h || (Boolean(e.include_subdomains) && host.endsWith("." + h));
  }
  const c = new URL(u.href);
  c.hash = "";
  return c.href === e.value;
}

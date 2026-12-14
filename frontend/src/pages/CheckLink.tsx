import { useSearchParams } from "react-router";
import { Page, Panel } from "../components/ui";
import { UrlChecker } from "../components/UrlChecker";

export function CheckLink() {
  const [sp] = useSearchParams();
  const url = sp.get("url") ?? "";
  return (
    <Page title="Check a link" intro="See what PhishGuard would do with a link before anyone clicks it. Checks made here appear in Verdict history as website checks.">
      <Panel><UrlChecker key={url} initialUrl={url} /></Panel>
    </Page>
  );
}

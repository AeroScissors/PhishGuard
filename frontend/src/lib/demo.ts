// Demonstration links for the "Check a link" page and the Get started guide.
// Data only: no expected result is stored here, the real detection engine decides.
export const DEMO_LINKS: { label: string; url: string }[] = [
  { label: "Ordinary website", url: "https://www.wikipedia.org/" },
  { label: "Look-alike sign-in address", url: "http://secure-login.paypal.com.verify-account.example/webscr?cmd=_login" },
  { label: "Sign-in page on a raw IP address", url: "http://192.0.2.44/office365/login.php?email=user" },
  { label: "Look-alike characters (punycode)", url: "https://xn--pple-43d.example/account/verify" },
];

export const DEMO_NOTE = "PhishGuard only reads these addresses and never opens them. Apart from Wikipedia, they use reserved example domains and documentation IP addresses that do not exist on the internet. The result comes from the real detection engine.";

// A host that exists only for the controlled policy test in Get started.
export const POLICY_TEST_HOST = "policy-test.phishguard.example";

export const REPOSITORY = 'https://github.com/Victorohrn/platform-visualizer';

export interface SiteConfig {
  siteUrl: string;
  demoUrl: string;
  teamMonthlyUrl: string | undefined;
  teamAnnualUrl: string | undefined;
  contactUrl: string;
  supportUrl: string;
}

const PUBLIC_ISSUES = `${REPOSITORY}/issues`;
const isPublic = (url: string) => url.toLowerCase().startsWith(PUBLIC_ISSUES.toLowerCase());
const PRIVATE = 'must be a private address once a checkout link is set, not the public issues of the repository.';

const LOCAL = new Set(['localhost', '127.0.0.1', '[::1]']);

/** Reads the VITE_* settings. An empty value counts as unset. Throws on anything that would end up as a broken link. */
export function readConfig(env: Record<string, string | undefined>): SiteConfig {
  const problems: string[] = [];
  const read = (name: string, { mail = false } = {}): string | undefined => {
    const value = env[name]?.trim();
    if (!value) return undefined;
    const url = URL.parse(value);
    if (!url) problems.push(`${name} is not a URL: ${value}`);
    else if (url.username || url.password) problems.push(`${name} must not hold a user name or password.`);
    else if (url.protocol === 'mailto:') {
      if (!mail) problems.push(`${name} must be an https: URL.`);
      else if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(decodeURIComponent(url.pathname)))
        problems.push(`${name} is not a mailto: address: ${value}`);
    } else if (url.protocol !== 'https:' && !(url.protocol === 'http:' && LOCAL.has(url.hostname))) {
      problems.push(
        `${name} must be an https: URL${mail ? ' or a mailto: address' : ''}. Only localhost may use http:. Got ${value}`,
      );
    }
    return value;
  };

  const siteUrl = read('VITE_SITE_URL') ?? 'https://platformvisualizer.dev';
  const site = URL.parse(siteUrl);
  if (site && (site.pathname !== '/' || site.search || site.hash))
    problems.push('VITE_SITE_URL must be an origin without a path, such as https://example.com');

  const config: SiteConfig = {
    siteUrl: site?.origin ?? siteUrl,
    demoUrl: read('VITE_DEMO_URL') ?? 'https://demo.platformvisualizer.dev',
    teamMonthlyUrl: read('VITE_CHECKOUT_TEAM_MONTHLY_URL'),
    teamAnnualUrl: read('VITE_CHECKOUT_TEAM_ANNUAL_URL'),
    contactUrl: read('VITE_ENTERPRISE_CONTACT_URL', { mail: true }) ?? PUBLIC_ISSUES,
    supportUrl: read('VITE_SUPPORT_URL', { mail: true }) ?? PUBLIC_ISSUES,
  };
  // A buyer sends an order number to these addresses.
  if (config.teamMonthlyUrl ?? config.teamAnnualUrl) {
    if (isPublic(config.contactUrl)) problems.push(`VITE_ENTERPRISE_CONTACT_URL ${PRIVATE}`);
    if (isPublic(config.supportUrl)) problems.push(`VITE_SUPPORT_URL ${PRIVATE}`);
  }
  if (problems.length > 0) throw new Error(`The site is not configured correctly:\n- ${problems.join('\n- ')}`);
  return config;
}

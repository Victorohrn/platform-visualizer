export interface Page {
  /** The address, and the directory of its index.html. */
  path: string;
  title: string;
  description: string;
  /** Kept out of search engines and the sitemap. Pages that still hold a [TODO: ...] under /legal/ are as well. */
  hidden?: boolean;
}

export const PAGES: Page[] = [
  {
    path: '/',
    title: 'Platform Visualizer: what goes down if this server fails?',
    description:
      'An automatic dependency map of your applications, servers and networks. See what each thing needs, what fails with it, and who has access. Open source and self-hosted.',
  },
  {
    path: '/pricing/',
    title: 'Pricing: Platform Visualizer',
    description:
      'The map, every connector, failure simulation, the access audit and all security controls are free under MIT. Team adds a compliance evidence pack and drift alerts for $399 a month.',
  },
  {
    path: '/docs/',
    title: 'Quickstart: Platform Visualizer',
    description:
      'Start Platform Visualizer on your own machine with Docker Compose or from source, sign in, and connect the first system.',
  },
  {
    path: '/docs/license/',
    title: 'Install a license key: Platform Visualizer',
    description:
      'Set PV_LICENSE_FILE or PV_LICENSE_KEY with Docker Compose, Docker, Kubernetes or from source. Keys are checked offline, so air-gapped hosts work the same way.',
  },
  {
    path: '/security/',
    title: 'Security and privacy: Platform Visualizer',
    description:
      'What Platform Visualizer contacts, what it reads, the three exceptions to read-only discovery, what it stores, and how releases are signed.',
  },
  {
    path: '/legal/terms/',
    title: 'Terms: Platform Visualizer',
    description: 'Terms of sale for Platform Visualizer Team and Enterprise licenses.',
  },
  {
    path: '/legal/privacy/',
    title: 'Privacy: Platform Visualizer',
    description: 'Privacy notice for this website and for license orders.',
  },
  {
    path: '/legal/commercial-license/',
    title: 'Commercial license in plain language: Platform Visualizer',
    description:
      'What the commercial license of the ee/ directory allows, in plain language, with a link to the full text.',
  },
  {
    path: '/thanks/',
    title: 'Thank you: Platform Visualizer',
    description: 'Your license key is on its way by email. What to do next.',
    hidden: true,
  },
  {
    path: '/404.html',
    title: 'Page not found: Platform Visualizer',
    description: 'There is no page at this address.',
    hidden: true,
  },
];

export const fileOf = ({ path }: Page) => (path.endsWith('/') ? `${path.slice(1)}index.html` : path.slice(1));

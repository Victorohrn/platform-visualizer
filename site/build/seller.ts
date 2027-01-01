/**
 * The facts about the seller that the legal and pricing pages need. Replace every [TODO: ...].
 * While one is left, the legal pages say that they are templates and stay out of search engines.
 */
const SELLER = {
  /** The registered name, with the registration number. */
  company: '[TODO: company name and registration number]',
  address: '[TODO: registered address]',
  /** A mailbox that somebody reads. Requests about personal data arrive here too. */
  email: '[TODO: contact email]',
  /** Completes "These terms follow ...", such as "the laws of Sweden". */
  law: '[TODO: governing law]',
  /** For Sweden: "Integritetsskyddsmyndigheten (IMY)". */
  authority: '[TODO: data protection authority]',
  /** Completes "It runs at ...": who hosts the server, and in which country. */
  hosting: '[TODO: hosting provider and country]',
  /** The day the terms take effect. */
  effective: '[TODO: date]',
};

/** Fills in {{seller "company"}} and the other facts. */
export const fillSeller = (html: string) =>
  html.replace(/\{\{seller "(\w+)"\}\}/g, (token, name: string) => {
    if (!Object.hasOwn(SELLER, name)) throw new Error(`Nothing to fill in for ${token}`);
    const value = SELLER[name as keyof typeof SELLER];
    return value.startsWith('[TODO:') ? `<code>${value}</code>` : value.replace(/&/g, '&amp;').replace(/</g, '&lt;');
  });

/** A page that still needs somebody with legal authority. */
export const isDraft = (html: string) => fillSeller(html).includes('[TODO:');

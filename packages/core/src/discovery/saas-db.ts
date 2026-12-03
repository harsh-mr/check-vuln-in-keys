/**
 * Curated 30-vendor SaaS DNS Signature Database.
 *
 * Every signature maps DNS TXT (SPF includes & domain verification tokens),
 * MX, NS, and CNAME signals to the vendor's ACTUAL OPERATIONAL ENDPOINT
 * (API / Auth / Webhook host — never marketing homepages).
 */

export interface SaasVendorSignature {
  id: string;
  name: string;
  category: string;
  /** Real operational TLS endpoint (API / auth / ingress — never www marketing page). */
  operationalHost: string;
  txtPatterns?: ReadonlyArray<{ pattern: RegExp; label: string }>;
  mxPatterns?: ReadonlyArray<{ pattern: RegExp; label: string }>;
  nsPatterns?: ReadonlyArray<{ pattern: RegExp; label: string }>;
  cnamePatterns?: ReadonlyArray<{ pattern: RegExp; label: string }>;
}

export interface DnsSignals {
  txt: string[];
  mx: string[];
  ns: string[];
  cnames: string[];
}

export interface MatchedSaasVendor {
  signature: SaasVendorSignature;
  detectedVia: string[];
}

export const SAAS_VENDOR_DB: readonly SaasVendorSignature[] = [
  {
    id: 'google-workspace',
    name: 'Google Workspace',
    category: 'Email & Identity',
    operationalHost: 'accounts.google.com',
    txtPatterns: [
      { pattern: /google-site-verification=/i, label: 'TXT:google-site-verification' },
      { pattern: /include:_spf\.google\.com/i, label: 'SPF:_spf.google.com' },
    ],
    mxPatterns: [
      { pattern: /(?:^|\.)(?:google\.com|googlemail\.com)$/i, label: 'MX:google' },
    ],
  },
  {
    id: 'microsoft-365',
    name: 'Microsoft 365 / Entra ID',
    category: 'Email & Identity',
    operationalHost: 'login.microsoftonline.com',
    txtPatterns: [
      { pattern: /^MS=ms\d+/i, label: 'TXT:MS-verification' },
      { pattern: /include:spf\.protection\.outlook\.com/i, label: 'SPF:outlook.com' },
    ],
    mxPatterns: [
      { pattern: /(?:^|\.)protection\.outlook\.com$/i, label: 'MX:outlook.com' },
    ],
  },
  {
    id: 'stripe',
    name: 'Stripe',
    category: 'Payments',
    operationalHost: 'api.stripe.com',
    txtPatterns: [
      { pattern: /stripe-verification=/i, label: 'TXT:stripe-verification' },
      { pattern: /include:.*stripe\.com/i, label: 'SPF:stripe.com' },
    ],
  },
  {
    id: 'github',
    name: 'GitHub',
    category: 'Source Control & CI',
    operationalHost: 'api.github.com',
    txtPatterns: [
      { pattern: /github-(?:domain-verification|challenge)/i, label: 'TXT:github-domain-verification' },
    ],
    cnamePatterns: [
      { pattern: /(?:^|\.)github\.io$/i, label: 'CNAME:github.io' },
    ],
  },
  {
    id: 'slack',
    name: 'Slack',
    category: 'Team Messaging',
    operationalHost: 'hooks.slack.com',
    txtPatterns: [
      { pattern: /slack-domain-verification=/i, label: 'TXT:slack-domain-verification' },
    ],
  },
  {
    id: 'sendgrid',
    name: 'Twilio SendGrid',
    category: 'Transactional Email',
    operationalHost: 'api.sendgrid.com',
    txtPatterns: [
      { pattern: /include:sendgrid\.net/i, label: 'SPF:sendgrid.net' },
    ],
    cnamePatterns: [
      { pattern: /(?:^|\.)sendgrid\.net$/i, label: 'CNAME:sendgrid.net' },
    ],
  },
  {
    id: 'postmark',
    name: 'Postmark',
    category: 'Transactional Email',
    operationalHost: 'api.postmarkapp.com',
    txtPatterns: [
      { pattern: /include:(?:spf\.)?mtasv\.net/i, label: 'SPF:mtasv.net' },
      { pattern: /postmarkapp\.com/i, label: 'TXT:postmark' },
    ],
    mxPatterns: [
      { pattern: /(?:^|\.)postmarkapp\.com$/i, label: 'MX:postmarkapp.com' },
    ],
  },
  {
    id: 'mailgun',
    name: 'Mailgun',
    category: 'Transactional Email',
    operationalHost: 'api.mailgun.net',
    txtPatterns: [
      { pattern: /include:mailgun\.org/i, label: 'SPF:mailgun.org' },
    ],
    mxPatterns: [
      { pattern: /(?:^|\.)mailgun\.org$/i, label: 'MX:mailgun.org' },
    ],
    cnamePatterns: [
      { pattern: /(?:^|\.)mailgun\.org$/i, label: 'CNAME:mailgun.org' },
    ],
  },
  {
    id: 'resend',
    name: 'Resend',
    category: 'Transactional Email',
    operationalHost: 'api.resend.com',
    txtPatterns: [
      { pattern: /include:.*resend\.com/i, label: 'SPF:resend.com' },
      { pattern: /resend-domain-verification/i, label: 'TXT:resend-verification' },
    ],
  },
  {
    id: 'hubspot',
    name: 'HubSpot',
    category: 'CRM & Marketing',
    operationalHost: 'api.hubapi.com',
    txtPatterns: [
      { pattern: /hubspot-developer-verification|hs-domain-verification/i, label: 'TXT:hubspot-verification' },
      { pattern: /include:.*hubspot(?:email)?\.net/i, label: 'SPF:hubspot' },
    ],
    cnamePatterns: [
      { pattern: /(?:^|\.)(?:hubspot\.net|hs-sites\.com|hubspotemail\.net)$/i, label: 'CNAME:hubspot' },
    ],
  },
  {
    id: 'datadog',
    name: 'Datadog',
    category: 'Observability',
    operationalHost: 'api.datadoghq.com',
    txtPatterns: [
      { pattern: /(?:datadog|dd)-domain-verification/i, label: 'TXT:datadog-verification' },
    ],
  },
  {
    id: 'linear',
    name: 'Linear',
    category: 'Issue Tracking',
    operationalHost: 'api.linear.app',
    txtPatterns: [
      { pattern: /linear-domain-verification/i, label: 'TXT:linear-domain-verification' },
    ],
  },
  {
    id: 'notion',
    name: 'Notion',
    category: 'Workspace & Docs',
    operationalHost: 'api.notion.com',
    txtPatterns: [
      { pattern: /notion-domain-verification/i, label: 'TXT:notion-domain-verification' },
    ],
  },
  {
    id: 'atlassian',
    name: 'Atlassian Cloud',
    category: 'Collaboration & Jira',
    operationalHost: 'api.atlassian.com',
    txtPatterns: [
      { pattern: /atlassian-domain-verification=/i, label: 'TXT:atlassian-domain-verification' },
      { pattern: /include:_spf\.atlassian\.net/i, label: 'SPF:atlassian.net' },
    ],
  },
  {
    id: 'cloudflare',
    name: 'Cloudflare',
    category: 'CDN & Edge DNS',
    operationalHost: 'api.cloudflare.com',
    nsPatterns: [
      { pattern: /(?:^|\.)ns\d*\.cloudflare\.com$/i, label: 'NS:cloudflare.com' },
    ],
    cnamePatterns: [
      { pattern: /(?:^|\.)cloudflare(?:\.net|\.com)$/i, label: 'CNAME:cloudflare' },
    ],
    txtPatterns: [
      { pattern: /cloudflare-verify/i, label: 'TXT:cloudflare-verify' },
      { pattern: /include:_spf\.mx\.cloudflare\.net/i, label: 'SPF:cloudflare.net' },
    ],
  },
  {
    id: 'aws',
    name: 'Amazon Web Services',
    category: 'Cloud Infrastructure',
    operationalHost: 'sts.us-east-1.amazonaws.com',
    nsPatterns: [
      { pattern: /(?:^|\.)awsdns-\d+\./i, label: 'NS:route53' },
    ],
    txtPatterns: [
      { pattern: /include:amazonses\.com/i, label: 'SPF:amazonses.com' },
      { pattern: /aws-domain-verification/i, label: 'TXT:aws-verification' },
    ],
    mxPatterns: [
      { pattern: /(?:^|\.)amazonses\.com$/i, label: 'MX:amazonses.com' },
    ],
    cnamePatterns: [
      { pattern: /(?:^|\.)(?:amazonaws\.com|cloudfront\.net)$/i, label: 'CNAME:aws' },
    ],
  },
  {
    id: 'vercel',
    name: 'Vercel',
    category: 'Frontend Cloud',
    operationalHost: 'api.vercel.com',
    nsPatterns: [
      { pattern: /(?:^|\.)vercel-dns\.com$/i, label: 'NS:vercel-dns.com' },
    ],
    cnamePatterns: [
      { pattern: /(?:^|\.)(?:vercel-dns\.com|vercel\.app)$/i, label: 'CNAME:vercel' },
    ],
    txtPatterns: [
      { pattern: /vc-domain-verify=/i, label: 'TXT:vc-domain-verify' },
    ],
  },
  {
    id: 'fastly',
    name: 'Fastly',
    category: 'Edge CDN',
    operationalHost: 'api.fastly.com',
    cnamePatterns: [
      { pattern: /(?:^|\.)fastly(?:lb)?\.net$/i, label: 'CNAME:fastly.net' },
    ],
    txtPatterns: [
      { pattern: /fastly-domain-delegation/i, label: 'TXT:fastly-domain-delegation' },
    ],
  },
  {
    id: 'twilio',
    name: 'Twilio',
    category: 'Communications API',
    operationalHost: 'api.twilio.com',
    txtPatterns: [
      { pattern: /twilio-domain-verification/i, label: 'TXT:twilio-domain-verification' },
    ],
  },
  {
    id: 'zendesk',
    name: 'Zendesk',
    category: 'Customer Support',
    operationalHost: 'api.zendesk.com',
    txtPatterns: [
      { pattern: /include:mail\.zendesk\.com/i, label: 'SPF:zendesk.com' },
      { pattern: /zendeskverification/i, label: 'TXT:zendeskverification' },
    ],
    cnamePatterns: [
      { pattern: /(?:^|\.)zendesk\.com$/i, label: 'CNAME:zendesk.com' },
    ],
  },
  {
    id: 'intercom',
    name: 'Intercom',
    category: 'Customer Messaging',
    operationalHost: 'api.intercom.io',
    txtPatterns: [
      { pattern: /intercom-domain-verification/i, label: 'TXT:intercom-verification' },
      { pattern: /include:.*intercom\.io/i, label: 'SPF:intercom.io' },
    ],
    cnamePatterns: [
      { pattern: /(?:^|\.)intercom\.help$/i, label: 'CNAME:intercom.help' },
    ],
  },
  {
    id: 'mailchimp',
    name: 'Mailchimp / Mandrill',
    category: 'Marketing Email',
    operationalHost: 'api.mailchimp.com',
    txtPatterns: [
      { pattern: /include:servers\.mcsv\.net/i, label: 'SPF:mcsv.net' },
      { pattern: /include:spf\.mandrillapp\.com/i, label: 'SPF:mandrillapp.com' },
    ],
    cnamePatterns: [
      { pattern: /(?:^|\.)(?:mailchimp\.com|mandrillapp\.com)$/i, label: 'CNAME:mailchimp' },
    ],
  },
  {
    id: 'salesforce',
    name: 'Salesforce',
    category: 'Enterprise CRM',
    operationalHost: 'login.salesforce.com',
    txtPatterns: [
      { pattern: /include:_spf\.salesforce\.com/i, label: 'SPF:salesforce.com' },
      { pattern: /salesforce-(?:domain-)?verification|pardot\d+/i, label: 'TXT:salesforce-verification' },
    ],
    cnamePatterns: [
      { pattern: /(?:^|\.)salesforce\.com$/i, label: 'CNAME:salesforce.com' },
    ],
  },
  {
    id: 'shopify',
    name: 'Shopify',
    category: 'Commerce Platform',
    operationalHost: 'api.shopify.com',
    txtPatterns: [
      { pattern: /include:shops\.shopify\.com/i, label: 'SPF:shopify.com' },
      { pattern: /shopify-verification/i, label: 'TXT:shopify-verification' },
    ],
    cnamePatterns: [
      { pattern: /(?:^|\.)(?:myshopify\.com|shopify\.com)$/i, label: 'CNAME:shopify' },
    ],
  },
  {
    id: 'zoom',
    name: 'Zoom',
    category: 'Video Communications',
    operationalHost: 'api.zoom.us',
    txtPatterns: [
      { pattern: /ZOOM_verify_/i, label: 'TXT:ZOOM_verify' },
      { pattern: /include:.*zoom\.us/i, label: 'SPF:zoom.us' },
    ],
  },
  {
    id: 'okta',
    name: 'Okta',
    category: 'Enterprise SSO',
    operationalHost: 'login.okta.com',
    txtPatterns: [
      { pattern: /okta-verification/i, label: 'TXT:okta-verification' },
      { pattern: /include:.*okta\.com/i, label: 'SPF:okta.com' },
    ],
    cnamePatterns: [
      { pattern: /(?:^|\.)okta(?:preview)?\.com$/i, label: 'CNAME:okta.com' },
    ],
  },
  {
    id: 'auth0',
    name: 'Auth0',
    category: 'Identity & Auth',
    operationalHost: 'auth0.com',
    txtPatterns: [
      { pattern: /auth0-verification/i, label: 'TXT:auth0-verification' },
    ],
    cnamePatterns: [
      { pattern: /(?:^|\.)auth0\.com$/i, label: 'CNAME:auth0.com' },
    ],
  },
  {
    id: 'openai',
    name: 'OpenAI',
    category: 'AI Platform',
    operationalHost: 'api.openai.com',
    txtPatterns: [
      { pattern: /openai-domain-verification=/i, label: 'TXT:openai-domain-verification' },
    ],
  },
  {
    id: 'anthropic',
    name: 'Anthropic',
    category: 'AI Platform',
    operationalHost: 'api.anthropic.com',
    txtPatterns: [
      { pattern: /anthropic-domain-verification=/i, label: 'TXT:anthropic-domain-verification' },
    ],
  },
  {
    id: 'docusign',
    name: 'DocuSign',
    category: 'E-Signature',
    operationalHost: 'account.docusign.com',
    txtPatterns: [
      { pattern: /docusign=/i, label: 'TXT:docusign-verification' },
      { pattern: /include:.*docusign\.net/i, label: 'SPF:docusign.net' },
    ],
  },
  {
    id: 'nic-gov-in',
    name: 'NIC / MeghRaj Gov Cloud',
    category: 'Government Cloud & Email',
    operationalHost: 'email.gov.in',
    mxPatterns: [
      { pattern: /(?:^|\.)(?:mgovcloud\.in|nic\.in|gov\.in)$/i, label: 'MX:nic/mgovcloud.in' },
    ],
    nsPatterns: [
      { pattern: /(?:^|\.)nic\.in$/i, label: 'NS:nic.in' },
    ],
    txtPatterns: [
      { pattern: /include:.*(?:nic\.in|mgovcloud\.in)/i, label: 'SPF:nic/mgovcloud' },
    ],
  },
  {
    id: 'zoho',
    name: 'Zoho Workplace',
    category: 'Email & Productivity',
    operationalHost: 'accounts.zoho.com',
    mxPatterns: [
      { pattern: /(?:^|\.)zoho\.(?:com|in|eu)$/i, label: 'MX:zoho' },
    ],
    txtPatterns: [
      { pattern: /include:zoho\.(?:com|in|eu)/i, label: 'SPF:zoho' },
      { pattern: /zoho-verification=/i, label: 'TXT:zoho-verification' },
    ],
  },
];

/**
 * Matches collected DNS signals (TXT, MX, NS, CNAME) against the curated SaaS
 * vendor signature database, returning deduplicated matches with provenance tags.
 */
export function matchSaasVendorsFromDns(signals: DnsSignals): MatchedSaasVendor[] {
  const matches: MatchedSaasVendor[] = [];

  for (const sig of SAAS_VENDOR_DB) {
    const reasons = new Set<string>();

    if (sig.txtPatterns) {
      for (const record of signals.txt) {
        for (const rule of sig.txtPatterns) {
          if (rule.pattern.test(record)) {
            reasons.add(rule.label);
          }
        }
      }
    }

    if (sig.mxPatterns) {
      for (const mx of signals.mx) {
        const clean = mx.toLowerCase().replace(/\.$/, '');
        for (const rule of sig.mxPatterns) {
          if (rule.pattern.test(clean)) {
            reasons.add(rule.label);
          }
        }
      }
    }

    if (sig.nsPatterns) {
      for (const ns of signals.ns) {
        const clean = ns.toLowerCase().replace(/\.$/, '');
        for (const rule of sig.nsPatterns) {
          if (rule.pattern.test(clean)) {
            reasons.add(rule.label);
          }
        }
      }
    }

    if (sig.cnamePatterns) {
      for (const cname of signals.cnames) {
        const clean = cname.toLowerCase().replace(/\.$/, '');
        for (const rule of sig.cnamePatterns) {
          if (rule.pattern.test(clean)) {
            reasons.add(rule.label);
          }
        }
      }
    }

    if (reasons.size > 0) {
      matches.push({
        signature: sig,
        detectedVia: [...reasons],
      });
    }
  }

  return matches;
}

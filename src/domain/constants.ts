export type PlatformGroup =
  | 'Code hosting'
  | 'File sharing'
  | 'Form builders'
  | 'Website builders'
  | 'Static hosting';

export interface UserContentPlatform {
  domain: string;
  displayName: string;
  group: PlatformGroup;
}

export const RiskThresholds = {
  MIN_DISPLAYED_SCORE: 5,
  LOW_RISK_MAX: 24,
  SUSPICIOUS_MAX: 49,
  DANGEROUS_MIN: 50,
  MAX_SCORE: 100,
} as const;

export const ShieldWording = {
  LOW_RISK_LABEL: 'LOW RISK',
  SUSPICIOUS_LABEL: 'SUSPICIOUS',
  DANGEROUS_LABEL: 'DANGEROUS',
  NO_KNOWN_THREATS: 'No known threats found.',
  NO_SCANNER_GUARANTEE: 'No scanner can guarantee a link is safe. Stay alert on the page.',
  FAMILY_GREEN_SENTENCE: 'No warning signs found. Still be careful with what you do on the page.',
  PHYSICAL_STICKER_TIP:
    'Check that the physical QR sticker has not been pasted over another sign before proceeding.',
  PAYMENT_EDUCATION_BANNER:
    'Scanning a QR code is only for SENDING money. You never need to scan a QR code to RECEIVE money. If someone asks you to scan a QR to receive money, it is a scam.',
} as const;

export const PenaltyWeights = {
  UPI_MALFORMED: 35,
  UPI_MISSING_PAYEE_NAME: 18,
  UPI_UNKNOWN_HANDLE: 16,
  UPI_NAME_MISMATCH: 20,
  UPI_PREFILLED_AMOUNT: 10,
  UPI_HIGH_AMOUNT: 18,
  UPI_CRITICAL_AMOUNT: 30,
  UPI_SCAM_NOTE: 45,

  WIFI_OPEN_NETWORK: 45,
  WIFI_WEAK_WEP: 40,
  WIFI_HIDDEN_SSID: 18,
  WIFI_BRAND_MIMICRY: 25,
  WIFI_SUSPICIOUS_CHARS: 22,
  WIFI_EVIL_TWIN: 55,
  WIFI_SECURITY_MISMATCH: 55,

  PLATFORM_BASE: 15,
  PLATFORM_DOWNLOAD: 10,
  PLATFORM_CREDENTIAL: 10,
  URL_SHORTENER: 26,
  URL_CLEARTEXT_HTTP: 24,
  URL_IP_HOST: 35,
  URL_PUNYCODE: 40,
  URL_SUSPICIOUS_TLD: 20,
  URL_EXCESSIVE_SUBDOMAINS: 18,
  URL_BRAND_LOOKALIKE: 45,
  URL_PHISHING_KEYWORDS: 20,
  URL_OBFUSCATED_LONG: 12,
  URL_AT_SYMBOL: 35,
  URL_OPEN_REDIRECT: 25,
  URL_EXECUTABLE_DOWNLOAD: 55,
  GENERIC_SUSPICIOUS_SMS: 35,
  GENERIC_EMBEDDED_LINK: 15,
} as const;

export const UPI_HIGH_AMOUNT_WARNING = 5000;
export const UPI_CRITICAL_AMOUNT_WARNING = 20000;

export const KNOWN_UPI_HANDLES = new Set<string>([
  'okicici',
  'oksbi',
  'okaxis',
  'okhdfcbank',
  'ybl',
  'ibl',
  'axl',
  'paytm',
  'ptyes',
  'ptaxis',
  'ptsbi',
  'pthdfc',
  'upi',
  'sbi',
  'icici',
  'hdfcbank',
  'apl',
  'rapl',
  'ikwik',
  'freecharge',
  'jupiteraxis',
  'slice',
  'fam',
  'naviaxis',
  'pingpay',
  'waicici',
  'wahdfcbank',
  'wasbi',
  'waaxis',
]);

export const SCAM_NOTE_KEYWORDS: readonly string[] = [
  'receive',
  'claim',
  'reward',
  'lottery',
  'prize',
  'winner',
  'cashback',
  'refund',
  'urgent',
  'kyc',
  'verify',
  'bonus',
  'gift',
  'collect',
  'credited',
];

export const WIFI_PUBLIC_BRAND_PATTERNS: readonly string[] = [
  'free_wifi',
  'free wifi',
  'airport_free',
  'airport free',
  'starbucks_guest',
  'starbucks',
  'hotel_free',
  'public_wifi',
  'guest_free',
  'mcdonalds',
  'railway_free',
  'metro_wifi',
];

export const SHORTENER_DOMAINS = new Set<string>([
  'bit.ly',
  'tinyurl.com',
  't.co',
  'goo.gl',
  'rb.gy',
  'is.gd',
  'cutt.ly',
  'ow.ly',
  'shorturl.at',
  'rebrand.ly',
  'tiny.cc',
  'bl.ink',
  'buff.ly',
]);

export const SUSPICIOUS_TLDS = new Set<string>([
  'xyz',
  'top',
  'tk',
  'ml',
  'ga',
  'cf',
  'gq',
  'zip',
  'mov',
  'click',
  'loan',
  'work',
  'support',
  'cam',
  'cfd',
  'sbs',
  'buzz',
]);

export const TRUSTED_BRANDS: readonly string[] = [
  'google',
  'paypal',
  'amazon',
  'microsoft',
  'apple',
  'netflix',
  'instagram',
  'facebook',
  'whatsapp',
  'hdfcbank',
  'icicibank',
  'sbi',
  'paytm',
  'phonepe',
];

export const PHISHING_KEYWORDS: readonly string[] = [
  'login',
  'signin',
  'verify',
  'update',
  'secure',
  'bank',
  'reward',
  'kyc',
  'wallet',
  'suspend',
  'confirm',
  'prize',
  'refund',
  'claim',
  'account',
];

export const OPEN_REDIRECT_KEYS = new Set<string>([
  'redirect',
  'redirect_uri',
  'redirect_url',
  'next',
  'url',
  'return',
  'returnurl',
  'dest',
  'destination',
  'goto',
  'continue',
]);

export const EXECUTABLE_EXTENSIONS: readonly string[] = [
  '.apk',
  '.exe',
  '.bat',
  '.msi',
  '.dmg',
  '.scr',
  '.sh',
  '.vbs',
  '.jar',
];

export const PLATFORM_DOWNLOAD_EXTENSIONS = [
  '.apk',
  '.exe',
  '.msi',
  '.zip',
  '.scr',
  '.bat',
  '.js',
  '.jar',
  '.dmg',
] as const;

export const PLATFORM_CREDENTIAL_KEYWORDS = [
  'login',
  'signin',
  'verify',
  'password',
  'otp',
  'kyc',
] as const;

export const USER_CONTENT_PLATFORMS: readonly UserContentPlatform[] = [
  { domain: 'github.com', displayName: 'GitHub', group: 'Code hosting' },
  { domain: 'gitlab.com', displayName: 'GitLab', group: 'Code hosting' },
  { domain: 'bitbucket.org', displayName: 'Bitbucket', group: 'Code hosting' },
  { domain: 'codepen.io', displayName: 'CodePen', group: 'Code hosting' },
  { domain: 'replit.com', displayName: 'Replit', group: 'Code hosting' },

  { domain: 'drive.google.com', displayName: 'Google Drive', group: 'File sharing' },
  { domain: 'docs.google.com', displayName: 'Google Docs', group: 'File sharing' },
  { domain: 'dropbox.com', displayName: 'Dropbox', group: 'File sharing' },
  { domain: 'onedrive.live.com', displayName: 'OneDrive', group: 'File sharing' },
  { domain: 'mediafire.com', displayName: 'MediaFire', group: 'File sharing' },
  { domain: 'mega.nz', displayName: 'MEGA', group: 'File sharing' },
  { domain: 'box.com', displayName: 'Box', group: 'File sharing' },

  { domain: 'forms.gle', displayName: 'Google Forms', group: 'Form builders' },
  { domain: 'typeform.com', displayName: 'Typeform', group: 'Form builders' },
  { domain: 'jotform.com', displayName: 'Jotform', group: 'Form builders' },
  { domain: 'surveymonkey.com', displayName: 'SurveyMonkey', group: 'Form builders' },
  { domain: 'airtable.com', displayName: 'Airtable', group: 'Form builders' },

  { domain: 'notion.site', displayName: 'Notion', group: 'Website builders' },
  { domain: 'canva.com', displayName: 'Canva', group: 'Website builders' },
  { domain: 'wixsite.com', displayName: 'Wix', group: 'Website builders' },
  { domain: 'blogspot.com', displayName: 'Blogger', group: 'Website builders' },
  { domain: 'webflow.io', displayName: 'Webflow', group: 'Website builders' },
  { domain: 'carrd.co', displayName: 'Carrd', group: 'Website builders' },
  { domain: 'wordpress.com', displayName: 'WordPress.com', group: 'Website builders' },
  { domain: 'sites.google.com', displayName: 'Google Sites', group: 'Website builders' },

  { domain: 'firebaseapp.com', displayName: 'Firebase Hosting', group: 'Static hosting' },
  { domain: 'web.app', displayName: 'Firebase Hosting', group: 'Static hosting' },
  { domain: 'vercel.app', displayName: 'Vercel', group: 'Static hosting' },
  { domain: 'netlify.app', displayName: 'Netlify', group: 'Static hosting' },
  { domain: 'github.io', displayName: 'GitHub Pages', group: 'Static hosting' },
  { domain: 'pages.dev', displayName: 'Cloudflare Pages', group: 'Static hosting' },
  { domain: 'herokuapp.com', displayName: 'Heroku', group: 'Static hosting' },
  { domain: 'onrender.com', displayName: 'Render', group: 'Static hosting' },
  { domain: 'workers.dev', displayName: 'Cloudflare Workers', group: 'Static hosting' },
  { domain: 'surge.sh', displayName: 'Surge', group: 'Static hosting' },
];

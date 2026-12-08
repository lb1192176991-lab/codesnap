/**
 * Compile-only consumer smoke test for lib/index.d.ts.
 *
 * This file is never executed (scripts/test.js only runs *.test.js files);
 * it exists so `npm run typecheck` verifies the published declarations stay
 * in sync with lib/index.js and compile cleanly under `strict: true`.
 */
import {
  extractVerification,
  extractCodes,
  extractActionLinks,
  rankCandidates,
  checkPhishingRisk,
  parseTotpInput,
  generateTotpCode,
  unwrapLink,
  type EmailMessage,
  type VerificationResult,
  type RankResult,
  type TotpEntry,
  type TotpCodeResult,
  type PhishingCheckResult,
  type ActionLink,
} from '../lib/index.js';

const message: EmailMessage = {
  id: 'msg-1',
  from: 'GitHub <noreply@github.com>',
  subject: 'Your GitHub verification code',
  body: 'Enter this verification code to sign in: 482913.',
  html: '<a href="https://github.com/login?code=482913">Confirm</a>',
  timestamp: Date.now(),
};

function consume<T>(value: T): T {
  return value;
}

export function typeProbe(): void {
  const verification: VerificationResult = extractVerification(message, {
    origin: 'https://github.com',
    now: Date.now(),
  });
  const code: string | null = verification.code;
  const codes: string[] = extractCodes('Codes: 111111 222222');

  const links: ActionLink[] = extractActionLinks(message, {
    hostname: 'github.com',
    hostName: 'github.com',
    siteDomain: 'github.com',
    names: [],
  });

  const ranked: RankResult = rankCandidates([message], {
    siteId: 'github',
    origin: 'https://github.com',
    now: Date.now(),
  });

  const phishing: PhishingCheckResult = checkPhishingRisk('https://github.com', ['github.com']);

  const totp: TotpEntry = parseTotpInput('otpauth://totp/Example?secret=JBSWY3DPEHPK3PXP');
  const totpPromise: Promise<TotpCodeResult> = generateTotpCode(totp);

  const unwrapped: string | null = unwrapLink(
    'https://www.google.com/url?q=https%3A%2F%2Fexample.com%2Fverify'
  );

  consume(code);
  consume(codes);
  consume(links);
  consume(ranked);
  consume(phishing);
  consume(totp);
  consume(totpPromise);
  consume(unwrapped);
}

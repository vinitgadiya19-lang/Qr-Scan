import {
  KNOWN_UPI_HANDLES,
  PenaltyWeights,
  SCAM_NOTE_KEYWORDS,
  UPI_CRITICAL_AMOUNT_WARNING,
  UPI_HIGH_AMOUNT_WARNING,
} from '../constants';
import { PaymentQrData, RuleResult, ThreatFinding, ThreatRule } from '../models';

export function parsePaymentQr(rawInput: string): PaymentQrData {
  const trimmed = rawInput.trim();
  const queryStart = trimmed.indexOf('?');
  const rawQuery = queryStart >= 0 ? trimmed.slice(queryStart + 1) : '';
  const extraParams: Record<string, string> = {};
  let isMalformed = !/^upi:\/\/pay(\?|$)/i.test(trimmed);

  let payeeAddress: string | null = null;
  let payeeName: string | null = null;
  let amount: string | null = null;
  let numericAmount: number | null = null;
  let currency: string | null = null;
  let note: string | null = null;
  let merchantCode: string | null = null;

  if (rawQuery.length > 0) {
    const pairs = rawQuery.split('&');
    for (const pair of pairs) {
      if (!pair) continue;
      const eqIdx = pair.indexOf('=');
      if (eqIdx < 0) {
        isMalformed = true;
        continue;
      }
      const key = decodeSafe(pair.slice(0, eqIdx)).trim().toLowerCase();
      const val = decodeSafe(pair.slice(eqIdx + 1)).trim();
      if (!key) {
        isMalformed = true;
        continue;
      }
      switch (key) {
        case 'pa':
          payeeAddress = val || null;
          break;
        case 'pn':
          payeeName = val || null;
          break;
        case 'am':
          amount = val || null;
          if (val) {
            const parsedNum = Number(val);
            if (Number.isFinite(parsedNum) && parsedNum > 0) {
              numericAmount = parsedNum;
            } else {
              isMalformed = true;
            }
          }
          break;
        case 'cu':
          currency = val || null;
          break;
        case 'tn':
          note = val || null;
          break;
        case 'mc':
          merchantCode = val || null;
          break;
        default:
          extraParams[key] = val;
          break;
      }
    }
  } else {
    isMalformed = true;
  }

  if (!payeeAddress || !/^[\w.\-]{2,}@[\w.\-]{2,}$/.test(payeeAddress)) {
    isMalformed = true;
  }

  return {
    kind: 'PAYMENT',
    raw: trimmed,
    payeeAddress,
    payeeName,
    amount,
    numericAmount,
    currency,
    note,
    merchantCode,
    extraParams,
    isMalformed,
  };
}

function decodeSafe(value: string): string {
  try {
    return decodeURIComponent(value.replace(/\+/g, ' '));
  } catch (err) {
    console.warn('Malformed percent encoding in UPI parameter:', err);
    return value;
  }
}

function findingToStatus(finding: ThreatFinding): RuleResult['status'] {
  return finding.severity === 'CRITICAL' || finding.severity === 'HIGH' ? 'FAILED' : 'WARNING';
}

const MalformedUpiRule: ThreatRule<PaymentQrData> = {
  id: 'upi_malformed',
  ruleName: 'UPI parameter format',
  evaluate(data) {
    if (!data.isMalformed) return null;
    return {
      id: 'upi_malformed',
      title: 'Malformed or tampered payment parameters',
      explanation:
        'This payment QR has missing, invalid, or tampered UPI fields. Legitimate merchant codes follow the standard UPI format with a valid payee ID.',
      severity: 'HIGH',
      points: PenaltyWeights.UPI_MALFORMED,
    };
  },
  describeCheck(data, finding) {
    if (finding) {
      return {
        ruleId: this.id,
        title: this.ruleName,
        status: findingToStatus(finding),
        explanation: 'UPI parameters are missing or malformed',
        penalty: finding.points,
      };
    }
    return {
      ruleId: this.id,
      title: this.ruleName,
      status: 'PASSED',
      explanation: `payee ID ${data.payeeAddress ?? 'unknown'} follows standard UPI syntax`,
      penalty: 0,
    };
  },
};

const MissingPayeeNameRule: ThreatRule<PaymentQrData> = {
  id: 'upi_missing_payee_name',
  ruleName: 'Payee name check',
  evaluate(data) {
    if (data.payeeName && data.payeeName.trim().length > 0) return null;
    return {
      id: 'upi_missing_payee_name',
      title: 'Missing payee name',
      explanation:
        'No business or recipient name is shown in the QR code, making it harder to confirm who receives your money.',
      severity: 'MEDIUM',
      points: PenaltyWeights.UPI_MISSING_PAYEE_NAME,
    };
  },
  describeCheck(data, finding) {
    if (finding) {
      return {
        ruleId: this.id,
        title: this.ruleName,
        status: findingToStatus(finding),
        explanation: 'no recipient name is included in the payment QR',
        penalty: finding.points,
      };
    }
    return {
      ruleId: this.id,
      title: this.ruleName,
      status: 'PASSED',
      explanation: `recipient name "${data.payeeName}" is present`,
      penalty: 0,
    };
  },
};

const UnknownUpiHandleRule: ThreatRule<PaymentQrData> = {
  id: 'upi_unknown_handle',
  ruleName: 'UPI bank handle',
  evaluate(data) {
    if (!data.payeeAddress || !data.payeeAddress.includes('@')) return null;
    const handle = data.payeeAddress.split('@')[1]?.toLowerCase() ?? '';
    if (!handle || KNOWN_UPI_HANDLES.has(handle)) return null;
    return {
      id: 'upi_unknown_handle',
      title: `Unrecognized UPI bank handle (@${handle})`,
      explanation:
        'The bank handle after "@" is not one of the common verified UPI payment provider handles. Verify the recipient carefully before paying.',
      severity: 'MEDIUM',
      points: PenaltyWeights.UPI_UNKNOWN_HANDLE,
    };
  },
  describeCheck(data, finding) {
    const handle = data.payeeAddress?.split('@')[1] ?? 'missing';
    if (finding) {
      return {
        ruleId: this.id,
        title: this.ruleName,
        status: findingToStatus(finding),
        explanation: `@${handle} is not in the common verified UPI handle list`,
        penalty: finding.points,
      };
    }
    return {
      ruleId: this.id,
      title: this.ruleName,
      status: 'PASSED',
      explanation: `@${handle} matches a recognized UPI provider suffix`,
      penalty: 0,
    };
  },
};

const PayeeNameMismatchRule: ThreatRule<PaymentQrData> = {
  id: 'upi_name_handle_mismatch',
  ruleName: 'Name vs UPI ID match',
  evaluate(data) {
    if (!data.payeeAddress || !data.payeeName) return null;
    const localPart = data.payeeAddress.split('@')[0]?.toLowerCase() ?? '';
    if (/^\d{8,}$/.test(localPart)) return null;
    const nameTokens = data.payeeName
      .toLowerCase()
      .split(/[^a-z0-9]+/)
      .filter((t) => t.length >= 3);
    if (nameTokens.length === 0) return null;
    const hasMatch = nameTokens.some((token) => localPart.includes(token));
    if (hasMatch) return null;
    return {
      id: 'upi_name_handle_mismatch',
      title: 'Payee name does not match UPI ID',
      explanation: `The displayed name "${data.payeeName}" does not resemble the UPI ID "${data.payeeAddress}". Scammers often spoof merchant names over personal accounts.`,
      severity: 'MEDIUM',
      points: PenaltyWeights.UPI_NAME_MISMATCH,
    };
  },
  describeCheck(data, finding) {
    if (finding) {
      return {
        ruleId: this.id,
        title: this.ruleName,
        status: findingToStatus(finding),
        explanation: `"${data.payeeName}" does not match ID "${data.payeeAddress}"`,
        penalty: finding.points,
      };
    }
    return {
      ruleId: this.id,
      title: this.ruleName,
      status: 'PASSED',
      explanation: 'recipient name and UPI ID show no mismatch',
      penalty: 0,
    };
  },
};

const PreFilledAmountRule: ThreatRule<PaymentQrData> = {
  id: 'upi_prefilled_amount',
  ruleName: 'Pre-filled amount',
  evaluate(data) {
    if (data.numericAmount === null) return null;
    const curr = data.currency ?? 'INR';
    return {
      id: 'upi_prefilled_amount',
      title: `Pre-filled payment amount (${curr} ${data.numericAmount.toLocaleString()})`,
      explanation:
        'This QR automatically locks in a payment amount. Confirm that you actually intend to pay this exact sum before authorizing.',
      severity: 'LOW',
      points: PenaltyWeights.UPI_PREFILLED_AMOUNT,
    };
  },
  describeCheck(data, finding) {
    if (finding) {
      return {
        ruleId: this.id,
        title: this.ruleName,
        status: findingToStatus(finding),
        explanation: `QR pre-fills ${data.currency ?? 'INR'} ${data.numericAmount?.toLocaleString()}`,
        penalty: finding.points,
      };
    }
    return {
      ruleId: this.id,
      title: this.ruleName,
      status: 'PASSED',
      explanation: 'no locked payment amount is pre-filled',
      penalty: 0,
    };
  },
};

const HighAmountRule: ThreatRule<PaymentQrData> = {
  id: 'upi_high_amount',
  ruleName: 'Amount threshold',
  evaluate(data) {
    if (data.numericAmount === null || data.numericAmount < UPI_HIGH_AMOUNT_WARNING) return null;
    const isCritical = data.numericAmount >= UPI_CRITICAL_AMOUNT_WARNING;
    return {
      id: 'upi_high_amount',
      title: isCritical ? 'Very high requested payment amount' : 'High requested payment amount',
      explanation: `The QR requests ${data.currency ?? 'INR'} ${data.numericAmount.toLocaleString()}. Large pre-filled QR transfers are common in advance-fee and refund scams.`,
      severity: isCritical ? 'HIGH' : 'MEDIUM',
      points: isCritical ? PenaltyWeights.UPI_CRITICAL_AMOUNT : PenaltyWeights.UPI_HIGH_AMOUNT,
    };
  },
  describeCheck(data, finding) {
    if (finding) {
      return {
        ruleId: this.id,
        title: this.ruleName,
        status: findingToStatus(finding),
        explanation: `requested amount ${data.currency ?? 'INR'} ${data.numericAmount?.toLocaleString()} exceeds high-value check`,
        penalty: finding.points,
      };
    }
    return {
      ruleId: this.id,
      title: this.ruleName,
      status: 'PASSED',
      explanation:
        data.numericAmount !== null
          ? `${data.currency ?? 'INR'} ${data.numericAmount.toLocaleString()} is below high-risk thresholds`
          : 'no high-value transfer requested',
      penalty: 0,
    };
  },
};

const UrgencyRewardNoteRule: ThreatRule<PaymentQrData> = {
  id: 'upi_scam_note_keywords',
  ruleName: 'Payment note wording',
  evaluate(data) {
    if (!data.note) return null;
    const lowerNote = data.note.toLowerCase();
    const matched = SCAM_NOTE_KEYWORDS.filter((kw) => lowerNote.includes(kw));
    if (matched.length === 0) return null;
    return {
      id: 'upi_scam_note_keywords',
      title: 'Suspicious reward or urgency wording in note',
      explanation: `The payment note contains lure words (${matched.slice(0, 3).join(', ')}). Remember: scanning a QR NEVER sends money into your account.`,
      severity: 'CRITICAL',
      points: PenaltyWeights.UPI_SCAM_NOTE,
    };
  },
  describeCheck(data, finding) {
    if (finding) {
      return {
        ruleId: this.id,
        title: this.ruleName,
        status: findingToStatus(finding),
        explanation: `note "${data.note}" contains scam lure keywords`,
        penalty: finding.points,
      };
    }
    return {
      ruleId: this.id,
      title: this.ruleName,
      status: 'PASSED',
      explanation: data.note
        ? `note "${data.note}" contains no reward or urgency lures`
        : 'no suspicious payment note text present',
      penalty: 0,
    };
  },
};

export const PAYMENT_RULES: ThreatRule<PaymentQrData>[] = [
  MalformedUpiRule,
  MissingPayeeNameRule,
  UnknownUpiHandleRule,
  PayeeNameMismatchRule,
  PreFilledAmountRule,
  HighAmountRule,
  UrgencyRewardNoteRule,
];

export function analyzePaymentQr(rawInput: string): {
  parsed: PaymentQrData;
  findings: ThreatFinding[];
  ruleResults: RuleResult[];
  summary: string;
} {
  const parsed = parsePaymentQr(rawInput);
  const findings: ThreatFinding[] = [];
  const ruleResults: RuleResult[] = [];

  for (const rule of PAYMENT_RULES) {
    const finding = rule.evaluate(parsed);
    if (finding) findings.push(finding);
    ruleResults.push(rule.describeCheck(parsed, finding));
  }

  const who = parsed.payeeName || parsed.payeeAddress || 'Unknown recipient';
  const amtPart =
    parsed.numericAmount !== null
      ? ` · ${parsed.currency ?? 'INR'} ${parsed.numericAmount.toLocaleString()}`
      : '';
  const summary = `Pay ${who}${amtPart}`;
  return { parsed, findings, ruleResults, summary };
}

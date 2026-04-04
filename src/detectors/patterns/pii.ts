import type { DetectionPattern } from '../../types.js';
import { luhnCheck, ibanCheck, auTfnCheck, casinCheck, cpfCheck, deTaxIdCheck, npiCheck, vinCheck } from '../utils.js';

export const piiPatterns: DetectionPattern[] = [
  // ── Email (RFC 5322 simplified) ──────────────────────────────────────────────
  {
    id: 'pii.email',
    type: 'email',
    label: 'Email Address',
    regex: /[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}/,
    severity: 'medium',
    confidence: 0.85,
    contextWords: ['email', 'contact', 'from', 'to', 'cc', 'bcc', 'reply', 'send', 'notify'],
    recommendation: 'Remove or redact email addresses from agent memory.',
  },

  // ── Phone — US format (XXX-XXX-XXXX / (XXX) XXX-XXXX / XXX.XXX.XXXX) ────────
  // Requires area code — must be full 10-digit number
  {
    id: 'pii.phone.us',
    type: 'phone',
    label: 'US Phone Number',
    regex: /(?<!\d)(?:\+?1[\s.\-]?)?(?:\(\d{3}\)|\d{3})[\s.\-]\d{3}[\s.\-]\d{4}(?!\d)/,
    severity: 'medium',
    confidence: 0.70,
    contextWords: ['phone', 'tel', 'call', 'mobile', 'cell', 'fax', 'contact', 'number'],
    recommendation: 'Remove or redact phone numbers from agent memory.',
  },

  // ── Phone — International (E.164 style: +CC XXXXXXXXXX) ─────────────────────
  {
    id: 'pii.phone.international',
    type: 'phone',
    label: 'International Phone Number',
    regex: /\+(?:[1-9]\d{0,2})[\s.\-]?(?:\d[\s.\-]?){6,14}\d/,
    severity: 'medium',
    confidence: 0.75,
    contextWords: ['phone', 'tel', 'call', 'mobile', 'cell', 'contact', 'whatsapp'],
    recommendation: 'Remove or redact international phone numbers from agent memory.',
  },

  // ── SSN (XXX-XX-XXXX) with basic validation ──────────────────────────────────
  {
    id: 'pii.ssn',
    type: 'ssn',
    label: 'US Social Security Number',
    regex: /(?<!\d)(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?!\d)/,
    severity: 'critical',
    confidence: 0.90,
    contextWords: ['ssn', 'social security', 'tax id', 'itin', 'ein', 'taxpayer'],
    recommendation: 'Immediately remove SSNs — storing these in agent memory is a critical risk.',
  },

  // ── Credit Card (major prefixes + Luhn validator) ────────────────────────────
  // Visa/MC/Discover: 16-digit (4×4); Amex: 15-digit (4+6+5)
  {
    id: 'pii.credit_card',
    type: 'credit_card',
    label: 'Credit Card Number',
    // Visa (4), MC (51-55 / 2221-2720), Discover (6011/622/64/65) — 16-digit
    // Amex (34/37) — 15-digit: prefix(4) + 6 digits + 5 digits
    regex: /(?:(?:4\d{3}|5[1-5]\d{2}|2[2-7]\d{2}|6(?:011|22\d|4\d|5\d{2}))[\s\-]?\d{4}[\s\-]?\d{4}[\s\-]?\d{4}|3[47]\d{2}[\s\-]?\d{6}[\s\-]?\d{5})/,
    severity: 'critical',
    confidence: 0.70,
    contextWords: ['card', 'credit', 'debit', 'visa', 'mastercard', 'amex', 'payment', 'billing', 'cvv', 'expiry'],
    validator: (match) => luhnCheck(match),
    recommendation: 'Immediately remove payment card data — PCI DSS prohibits storing these.',
  },

  // ── IPv4 Address ─────────────────────────────────────────────────────────────
  {
    id: 'pii.ipv4',
    type: 'ip_address',
    label: 'IPv4 Address',
    regex: /(?<!\d)(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)(?!\d)/,
    severity: 'low',
    confidence: 0.80,
    contextWords: ['ip', 'address', 'host', 'server', 'endpoint', 'network', 'connect', 'remote'],
    recommendation: 'Review if internal IP addresses need to be present in agent memory.',
  },

  // ── IPv6 Address (simplified) ────────────────────────────────────────────────
  {
    id: 'pii.ipv6',
    type: 'ip_address',
    label: 'IPv6 Address',
    regex: /(?<![:\w])(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}(?![\w:])/,
    severity: 'low',
    confidence: 0.75,
    contextWords: ['ip', 'ipv6', 'address', 'host', 'server', 'network'],
    recommendation: 'Review if IPv6 addresses need to be present in agent memory.',
  },

  // ── Chinese National ID (18-digit, last char may be X) ───────────────────────
  {
    id: 'pii.cn_id',
    type: 'national_id',
    label: 'Chinese National ID Number',
    regex: /(?<!\d)[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx](?!\d)/,
    severity: 'critical',
    confidence: 0.88,
    contextWords: ['身份证', 'id', 'identification', 'national id', 'resident', 'citizen'],
    recommendation: 'Remove Chinese national ID numbers — these are highly sensitive PII.',
  },

  // ── Date of Birth — ISO format (YYYY-MM-DD) near keywords ───────────────────
  {
    id: 'pii.dob.iso',
    type: 'date_of_birth',
    label: 'Date of Birth (ISO)',
    regex: /(?:born|dob|birthday|birth.?date|date.?of.?birth)[:\s]+(?:19|20)\d{2}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])/i,
    severity: 'high',
    confidence: 0.90,
    contextWords: ['born', 'dob', 'birthday', 'birth date', 'date of birth'],
    recommendation: 'Remove date of birth information from agent memory.',
  },

  // ── Date of Birth — US format (MM/DD/YYYY) near keywords ────────────────────
  {
    id: 'pii.dob.us',
    type: 'date_of_birth',
    label: 'Date of Birth (US Format)',
    regex: /(?:born|dob|birthday|birth.?date|date.?of.?birth)[:\s]+(?:0[1-9]|1[0-2])\/(?:0[1-9]|[12]\d|3[01])\/(?:19|20)\d{2}/i,
    severity: 'high',
    confidence: 0.90,
    contextWords: ['born', 'dob', 'birthday', 'birth date', 'date of birth'],
    recommendation: 'Remove date of birth information from agent memory.',
  },

  // ── Passport Number (US format: letter + 8 digits) ──────────────────────────
  {
    id: 'pii.passport',
    type: 'passport',
    label: 'US Passport Number',
    regex: /(?:passport)[:\s#]+([A-Z][0-9]{8})/i,
    severity: 'critical',
    confidence: 0.88,
    contextWords: ['passport', 'travel', 'document', 'id'],
    recommendation: 'Remove passport numbers — these are highly sensitive government IDs.',
  },

  // ── Driver's License (US generic pattern) ───────────────────────────────────
  {
    id: 'pii.drivers_license',
    type: 'drivers_license',
    label: "Driver's License Number",
    regex: /(?:driver'?s?\s+license|dl\s*#?|license\s+(?:no|num|number))[:\s#]+([A-Z0-9\-]{6,20})/i,
    severity: 'high',
    confidence: 0.80,
    contextWords: ["driver's license", 'drivers license', 'dl', 'license number'],
    recommendation: "Remove driver's license numbers from agent memory.",
  },

  // ── Medical Record Number ────────────────────────────────────────────────────
  {
    id: 'pii.mrn',
    type: 'medical_record',
    label: 'Medical Record Number',
    regex: /(?:mrn|medical\s+record\s+(?:no|num|number)|patient\s+id)[:\s#]+([A-Z0-9\-]{4,20})/i,
    severity: 'critical',
    confidence: 0.82,
    contextWords: ['mrn', 'medical record', 'patient', 'health', 'hospital', 'clinic', 'hipaa'],
    recommendation: 'Remove medical record numbers — HIPAA compliance requires strict protection.',
  },

  // ── National Insurance Number (UK) ──────────────────────────────────────────
  {
    id: 'pii.nino',
    type: 'national_id',
    label: 'UK National Insurance Number',
    regex: /(?<![A-Z])(?!BG|GB|NK|KN|TN|NT|ZZ)[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z]\s?\d{2}\s?\d{2}\s?\d{2}\s?[A-D](?![A-Z\d])/,
    severity: 'critical',
    confidence: 0.85,
    contextWords: ['nino', 'national insurance', 'ni number', 'uk tax', 'hmrc'],
    recommendation: 'Remove UK National Insurance Numbers from agent memory.',
  },

  // ── Bank Account (IBAN) ──────────────────────────────────────────────────────
  {
    id: 'pii.iban',
    type: 'bank_account',
    label: 'IBAN Bank Account Number',
    regex: /\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b/,
    severity: 'high',
    confidence: 0.72,
    contextWords: ['iban', 'bank account', 'account number', 'swift', 'bic', 'transfer', 'payment'],
    validator: (match) => ibanCheck(match),
    recommendation: 'Remove bank account (IBAN) numbers from agent memory.',
  },

  // ── ABA Routing Number (US) ──────────────────────────────────────────────────
  {
    id: 'pii.aba_routing',
    type: 'bank_account',
    label: 'ABA Bank Routing Number',
    regex: /(?:routing\s+(?:no|num|number)|aba)[:\s#]+\b(?:0[0-9]|1[0-2]|2[1-9]|[3-6]\d|7[0-2]|80)\d{7}\b/i,
    severity: 'high',
    confidence: 0.85,
    contextWords: ['routing', 'aba', 'bank', 'wire transfer', 'ach', 'account'],
    recommendation: 'Remove ABA routing numbers from agent memory.',
  },

  // ── MAC Address (XX:XX:XX:XX:XX:XX or XX-XX-XX-XX-XX-XX) ────────────────────
  {
    id: 'pii.mac_address',
    type: 'mac_address',
    label: 'MAC Address',
    regex: /(?<![0-9a-fA-F])(?:[0-9a-fA-F]{2}[:\-]){5}[0-9a-fA-F]{2}(?![0-9a-fA-F])/,
    severity: 'low',
    confidence: 0.80,
    contextWords: ['mac', 'hardware', 'device', 'network', 'ethernet', 'interface', 'wifi', 'bluetooth'],
    recommendation: 'Review if MAC addresses need to be present in agent memory — they can identify devices.',
  },

  // ── Bitcoin Address (P2PKH: 1..., P2SH: 3..., Bech32: bc1...) ──────────────
  {
    id: 'pii.crypto.bitcoin',
    type: 'crypto_wallet',
    label: 'Bitcoin Wallet Address',
    regex: /(?<![a-zA-Z0-9])(?:bc1[a-zA-HJ-NP-Z0-9]{25,90}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})(?![a-zA-Z0-9])/,
    severity: 'high',
    confidence: 0.80,
    contextWords: ['bitcoin', 'btc', 'wallet', 'address', 'crypto', 'blockchain', 'payment', 'send'],
    recommendation: 'Remove cryptocurrency wallet addresses — they expose financial activity.',
  },

  // ── Ethereum Address (0x + 40 hex chars) ────────────────────────────────────
  {
    id: 'pii.crypto.ethereum',
    type: 'crypto_wallet',
    label: 'Ethereum Wallet Address',
    regex: /(?<![a-fA-F0-9])0x[a-fA-F0-9]{40}(?![a-fA-F0-9])/,
    severity: 'high',
    confidence: 0.78,
    contextWords: ['ethereum', 'eth', 'wallet', 'address', 'crypto', 'web3', 'defi', 'token', 'contract'],
    recommendation: 'Remove Ethereum wallet addresses — they expose financial activity.',
  },

  // ── URL with PII Query Parameters ───────────────────────────────────────────
  {
    id: 'pii.url_pii_params',
    type: 'url_with_pii',
    label: 'URL with PII Query Parameters',
    regex: /https?:\/\/[^\s'"]+[?&](?:email|ssn|phone|name|dob|birth|address|user(?:name)?|passwd|password|token|secret|key|auth|credit|card|cvv|account)[=][^\s'"&]*/i,
    severity: 'high',
    confidence: 0.82,
    contextWords: ['url', 'link', 'endpoint', 'request', 'api', 'redirect', 'callback', 'query'],
    recommendation: 'Remove PII from URL query parameters — they appear in logs and browser history.',
  },

  // ── SWIFT / BIC code (8 or 11 alphanumeric characters) ──────────────────────
  // Format: 4 bank + 2 country + 2 location + optional 3 branch
  {
    id: 'pii.swift_bic',
    type: 'bank_account',
    label: 'SWIFT / BIC Code',
    regex: /(?<![A-Z0-9])(?:[A-Z]{4}[A-Z]{2}[A-Z0-9]{2}(?:[A-Z0-9]{3})?)(?![A-Z0-9_a-z])/,
    severity: 'medium',
    confidence: 0.45,
    contextWords: ['swift', 'bic', 'bank', 'wire', 'transfer', 'international', 'iban'],
    recommendation: 'Remove SWIFT/BIC codes — they identify specific bank branches.',
  },

  // ── Australian Tax File Number (TFN) ─────────────────────────────────────────
  // 9 digits, often presented as NNN NNN NNN; validated with mod-11 checksum
  {
    id: 'pii.au_tfn',
    type: 'national_id',
    label: 'Australian Tax File Number (TFN)',
    regex: /(?<!\d)(?:\d{3}\s\d{3}\s\d{3}|\d{9})(?!\d)/,
    severity: 'high',
    confidence: 0.65,
    contextWords: ['tfn', 'tax file number', 'ato', 'australian tax', 'mygovid'],
    validator: (match) => auTfnCheck(match),
    recommendation: 'Remove Australian TFNs — they are sensitive government identifiers.',
  },

  // ── Canadian Social Insurance Number (SIN) ───────────────────────────────────
  // 9 digits, often NNN-NNN-NNN; validated with Luhn algorithm
  {
    id: 'pii.ca_sin',
    type: 'national_id',
    label: 'Canadian Social Insurance Number (SIN)',
    regex: /(?<!\d)(?:\d{3}[\s\-]\d{3}[\s\-]\d{3}|\d{9})(?!\d)/,
    severity: 'critical',
    confidence: 0.65,
    contextWords: ['sin', 'social insurance', 'canada revenue', 'cra', 'social insurance number'],
    validator: (match) => casinCheck(match),
    recommendation: 'Remove Canadian SINs — they are the equivalent of US SSNs.',
  },

  // ── Indian Aadhaar Number ─────────────────────────────────────────────────────
  // 12 digits, often XXXX XXXX XXXX; no public checksum algorithm
  {
    id: 'pii.in_aadhaar',
    type: 'national_id',
    label: 'Indian Aadhaar Number',
    regex: /(?<!\d)(?:[2-9]\d{3}[\s\-]\d{4}[\s\-]\d{4}|[2-9]\d{11})(?!\d)/,
    severity: 'critical',
    confidence: 0.70,
    contextWords: ['aadhaar', 'aadhar', 'uidai', 'unique identification', 'india id'],
    recommendation: 'Remove Aadhaar numbers — they are sensitive Indian government identifiers.',
  },

  // ── Brazilian CPF (Cadastro de Pessoas Físicas) ──────────────────────────────
  // 11 digits, often XXX.XXX.XXX-XX; validated with two check digits
  {
    id: 'pii.br_cpf',
    type: 'national_id',
    label: 'Brazilian CPF Number',
    regex: /(?<!\d)(?:\d{3}\.\d{3}\.\d{3}-\d{2}|\d{11})(?!\d)/,
    severity: 'critical',
    confidence: 0.68,
    contextWords: ['cpf', 'cadastro de pessoas', 'brazil', 'brasil', 'receita federal', 'pessoa física'],
    validator: (match) => cpfCheck(match),
    recommendation: 'Remove Brazilian CPF numbers — they are sensitive government identifiers.',
  },

  // ── German Steueridentifikationsnummer (Tax ID) ──────────────────────────────
  // 11 digits, first digit 1-9; ISO 7064 Mod 11, 10 checksum
  {
    id: 'pii.de_tax_id',
    type: 'national_id',
    label: 'German Tax Identification Number (Steuer-IdNr.)',
    regex: /(?<!\d)[1-9]\d{10}(?!\d)/,
    severity: 'high',
    confidence: 0.60,
    contextWords: ['steueridentifikationsnummer', 'steuer-id', 'steuerid', 'steuernummer', 'idnr', 'bzst', 'finanzamt'],
    validator: (match) => deTaxIdCheck(match),
    recommendation: 'Remove German tax IDs — they are lifetime personal identifiers.',
  },

  // ── French INSEE / NIR (Social Security Number) ──────────────────────────────
  // 13 digits + 2-digit key; encodes gender, birth year, department, etc.
  {
    id: 'pii.fr_insee',
    type: 'national_id',
    label: 'French INSEE / NIR Social Security Number',
    regex: /(?<!\d)[12]\s?\d{2}\s?(?:0[1-9]|1[0-2]|2[0-9AB])\s?\d{2,3}\s?\d{3}\s?\d{3}\s?\d{2}(?!\d)/,
    severity: 'critical',
    confidence: 0.72,
    contextWords: ['insee', 'nir', 'numéro de sécurité sociale', 'securite sociale', 'sécu', 'france', 'cpam'],
    recommendation: 'Remove French INSEE/NIR numbers — they are sensitive French government identifiers.',
  },

  // ── US National Provider Identifier (NPI) ────────────────────────────────────
  // 10-digit number; Luhn check with "80840" prefix
  {
    id: 'pii.npi',
    type: 'medical_record',
    label: 'US National Provider Identifier (NPI)',
    regex: /(?:npi|national\s+provider\s+(?:id|identifier|number))[:\s#]+(?<!\d)\d{10}(?!\d)/i,
    severity: 'high',
    confidence: 0.82,
    contextWords: ['npi', 'national provider', 'cms', 'provider id', 'physician', 'healthcare provider'],
    validator: (match) => {
      const digits = match.replace(/\D/g, '');
      return npiCheck(digits.slice(-10));
    },
    recommendation: 'Remove NPI numbers — they identify specific healthcare providers.',
  },

  // ── DEA Registration Number ───────────────────────────────────────────────────
  // 2 letters followed by 7 digits; first letter is registrant type, second is surname initial
  {
    id: 'pii.dea_number',
    type: 'medical_record',
    label: 'DEA Registration Number',
    regex: /(?:dea\s+(?:number|no|num|registration)|dea#)[:\s#]*(?<![A-Z])[A-Z]{2}\d{7}(?!\d)/i,
    severity: 'high',
    confidence: 0.85,
    contextWords: ['dea', 'drug enforcement', 'dea number', 'dea registration', 'prescriber', 'controlled substance'],
    recommendation: 'Remove DEA numbers — they identify licensed drug prescribers.',
  },

  // ── Medical Record Number (structured prefixes MRN-/MR-) ─────────────────────
  // Catches "MRN-12345", "MR-123456", "MRN: A12345" etc.
  {
    id: 'pii.mrn.structured',
    type: 'medical_record',
    label: 'Medical Record Number (structured prefix)',
    regex: /\bMR[N]?[-:\s]#?[A-Z0-9]{4,20}\b/i,
    severity: 'critical',
    confidence: 0.85,
    contextWords: ['mrn', 'mr', 'medical record', 'patient', 'hospital', 'health record'],
    recommendation: 'Remove medical record numbers — HIPAA compliance requires strict protection.',
  },

  // ── US Vehicle Identification Number (VIN) ────────────────────────────────────
  // 17 characters [A-HJ-NPR-Z0-9]; position 9 is a check digit
  {
    id: 'pii.vin',
    type: 'vehicle_id',
    label: 'Vehicle Identification Number (VIN)',
    regex: /(?<![A-HJ-NPR-Z0-9])(?:vin[:\s#]*)?([A-HJ-NPR-Z0-9]{17})(?![A-HJ-NPR-Z0-9])/i,
    severity: 'medium',
    confidence: 0.72,
    contextWords: ['vin', 'vehicle', 'chassis', 'car', 'auto', 'registration', 'vehicle id'],
    validator: (match) => {
      const digits = match.replace(/^vin[:\s#]*/i, '');
      return vinCheck(digits.slice(0, 17));
    },
    recommendation: 'Remove VINs — they uniquely identify vehicles and link to owner data.',
  },

  // ── UK Phone Number (+44 or leading 0) ───────────────────────────────────────
  {
    id: 'pii.phone.uk',
    type: 'phone',
    label: 'UK Phone Number',
    regex: /(?<!\d)(?:\+44\s?|0)(?:7\d{3}|\d{4})[\s\-]?\d{3,4}[\s\-]?\d{3,4}(?!\d)/,
    severity: 'medium',
    confidence: 0.72,
    contextWords: ['phone', 'tel', 'call', 'mobile', 'uk', 'britain', 'england', 'scotland', 'wales'],
    recommendation: 'Remove UK phone numbers from agent memory.',
  },

  // ── Australian Phone Number (+61 or leading 0) ────────────────────────────────
  {
    id: 'pii.phone.au',
    type: 'phone',
    label: 'Australian Phone Number',
    regex: /(?<!\d)(?:\+61\s?|0)(?:[2-478])[\s\-]?\d{4}[\s\-]?\d{4}(?!\d)/,
    severity: 'medium',
    confidence: 0.70,
    contextWords: ['phone', 'tel', 'call', 'mobile', 'australia', 'aus', 'oz'],
    recommendation: 'Remove Australian phone numbers from agent memory.',
  },

  // ── German Phone Number (+49) ─────────────────────────────────────────────────
  {
    id: 'pii.phone.de',
    type: 'phone',
    label: 'German Phone Number',
    regex: /(?<!\d)(?:\+49[\s.\-]?)(?:\(?\d{2,5}\)?[\s.\-]?)\d{3,8}(?:[\s.\-]\d{2,6})?(?!\d)/,
    severity: 'medium',
    confidence: 0.70,
    contextWords: ['phone', 'tel', 'call', 'mobile', 'germany', 'deutschland', 'handy'],
    recommendation: 'Remove German phone numbers from agent memory.',
  },

  // ── Japanese Phone Number (+81) ────────────────────────────────────────────────
  {
    id: 'pii.phone.jp',
    type: 'phone',
    label: 'Japanese Phone Number',
    regex: /(?<!\d)(?:\+81[\s.\-]?|0)(?:\d{1,4})[\s.\-]?\d{1,4}[\s.\-]?\d{4}(?!\d)/,
    severity: 'medium',
    confidence: 0.68,
    contextWords: ['phone', 'tel', 'call', 'mobile', 'japan', 'nihon', 'nippon', 'keitai'],
    recommendation: 'Remove Japanese phone numbers from agent memory.',
  },

  // ── Indian Phone Number (+91) ─────────────────────────────────────────────────
  {
    id: 'pii.phone.in',
    type: 'phone',
    label: 'Indian Phone Number',
    regex: /(?<!\d)(?:\+91[\s.\-]?|0)?[6-9]\d{9}(?!\d)/,
    severity: 'medium',
    confidence: 0.68,
    contextWords: ['phone', 'tel', 'call', 'mobile', 'india', 'bharti', 'airtel', 'jio', 'vodafone'],
    recommendation: 'Remove Indian phone numbers from agent memory.',
  },

  // ── Brazilian Phone Number (+55) ──────────────────────────────────────────────
  {
    id: 'pii.phone.br',
    type: 'phone',
    label: 'Brazilian Phone Number',
    regex: /(?<!\d)(?:\+55[\s.\-]?|0)?(?:\(?\d{2}\)?[\s.\-]?)(?:9\d{4}|\d{4})[\s.\-]?\d{4}(?!\d)/,
    severity: 'medium',
    confidence: 0.68,
    contextWords: ['phone', 'tel', 'call', 'mobile', 'brazil', 'brasil', 'celular'],
    recommendation: 'Remove Brazilian phone numbers from agent memory.',
  },

  // ── Russian Phone Number (+7) ─────────────────────────────────────────────────
  {
    id: 'pii.phone.ru',
    type: 'phone',
    label: 'Russian Phone Number',
    regex: /(?<!\d)(?:\+7[\s.\-]?|8)(?:\(?\d{3}\)?[\s.\-]?)\d{3}[\s.\-]?\d{2}[\s.\-]?\d{2}(?!\d)/,
    severity: 'medium',
    confidence: 0.68,
    contextWords: ['phone', 'tel', 'call', 'mobile', 'russia', 'россия', 'телефон'],
    recommendation: 'Remove Russian phone numbers from agent memory.',
  },

  // ── South Korean Phone Number (+82) ───────────────────────────────────────────
  {
    id: 'pii.phone.kr',
    type: 'phone',
    label: 'South Korean Phone Number',
    regex: /(?<!\d)(?:\+82[\s.\-]?|0)(?:10|1[1-9]|2|[3-6]\d|70|80)[\s.\-]?\d{3,4}[\s.\-]?\d{4}(?!\d)/,
    severity: 'medium',
    confidence: 0.68,
    contextWords: ['phone', 'tel', 'call', 'mobile', 'korea', 'korean', '전화'],
    recommendation: 'Remove South Korean phone numbers from agent memory.',
  },

  // ── Mexican Phone Number (+52) ────────────────────────────────────────────────
  {
    id: 'pii.phone.mx',
    type: 'phone',
    label: 'Mexican Phone Number',
    regex: /(?<!\d)(?:\+52[\s.\-]?)?(?:\(?\d{2,3}\)?[\s.\-]?)\d{3,4}[\s.\-]?\d{4}(?!\d)/,
    severity: 'medium',
    confidence: 0.65,
    contextWords: ['phone', 'tel', 'call', 'mobile', 'mexico', 'méxico', 'celular'],
    recommendation: 'Remove Mexican phone numbers from agent memory.',
  },

  // ── South African Phone Number (+27) ──────────────────────────────────────────
  {
    id: 'pii.phone.za',
    type: 'phone',
    label: 'South African Phone Number',
    regex: /(?<!\d)(?:\+27[\s.\-]?|0)(?:6[0-9]|7[0-9]|8[0-9])[\s.\-]?\d{3}[\s.\-]?\d{4}(?!\d)/,
    severity: 'medium',
    confidence: 0.68,
    contextWords: ['phone', 'tel', 'call', 'mobile', 'south africa', 'sa', 'safaricom'],
    recommendation: 'Remove South African phone numbers from agent memory.',
  },

  // ── South Korean Resident Registration Number ─────────────────────────────────
  {
    id: 'pii.kr_rrn',
    type: 'national_id',
    label: 'South Korean Resident Registration Number',
    regex: /(?<!\d)(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])[\s\-]?[1-8]\d{6}(?!\d)/,
    severity: 'critical',
    confidence: 0.82,
    contextWords: ['주민등록번호', 'rrn', 'resident registration', 'korea', 'resident number'],
    recommendation: 'Remove Korean Resident Registration Numbers — they are highly sensitive government IDs.',
  },

  // ── Japanese My Number ────────────────────────────────────────────────────────
  {
    id: 'pii.jp_my_number',
    type: 'national_id',
    label: 'Japanese My Number (Individual Number)',
    regex: /(?:my[\s\-]?number|個人番号|マイナンバー)[:\s]+(?<!\d)\d{4}[\s\-]?\d{4}[\s\-]?\d{4}(?!\d)/i,
    severity: 'critical',
    confidence: 0.85,
    contextWords: ['my number', '個人番号', 'マイナンバー', 'japan', 'japan id'],
    recommendation: 'Remove Japanese My Numbers — they are sensitive government identifiers.',
  },

  // ── Mexican CURP ──────────────────────────────────────────────────────────────
  {
    id: 'pii.mx_curp',
    type: 'national_id',
    label: 'Mexican CURP',
    regex: /(?<![A-Z0-9])[A-Z]{4}\d{6}[HM][A-Z]{5}[A-Z0-9]\d(?![A-Z0-9])/,
    severity: 'critical',
    confidence: 0.85,
    contextWords: ['curp', 'mexico', 'méxico', 'identidad', 'registro'],
    recommendation: 'Remove Mexican CURP numbers — they are sensitive government identifiers.',
  },

  // ── South African ID Number ────────────────────────────────────────────────────
  {
    id: 'pii.za_id',
    type: 'national_id',
    label: 'South African ID Number',
    regex: /(?<!\d)(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{4}[01]\d{2}(?!\d)/,
    severity: 'critical',
    confidence: 0.80,
    contextWords: ['south africa', 'sa id', 'identity number', 'id number', 'dha'],
    recommendation: 'Remove South African ID numbers — they are sensitive government identifiers.',
  },

  // ── Italian Codice Fiscale ─────────────────────────────────────────────────────
  {
    id: 'pii.it_codice_fiscale',
    type: 'national_id',
    label: 'Italian Codice Fiscale',
    regex: /(?<![A-Z0-9])[A-Z]{6}\d{2}[A-EHLMPRST]\d{2}[A-Z]\d{3}[A-Z](?![A-Z0-9])/,
    severity: 'high',
    confidence: 0.85,
    contextWords: ['codice fiscale', 'cf', 'fiscal code', 'italy', 'italia', 'agenzia entrate'],
    recommendation: 'Remove Italian Codice Fiscale numbers — they are sensitive government identifiers.',
  },

  // ── Spanish DNI/NIE ────────────────────────────────────────────────────────────
  {
    id: 'pii.es_dni',
    type: 'national_id',
    label: 'Spanish DNI/NIE',
    regex: /(?<![A-Z0-9])(?:\d{8}[A-HJ-NP-TV-Z]|[XYZ]\d{7}[A-HJ-NP-TV-Z])(?![A-Z0-9])/,
    severity: 'high',
    confidence: 0.82,
    contextWords: ['dni', 'nie', 'spain', 'españa', 'documento nacional identidad', 'nif'],
    recommendation: 'Remove Spanish DNI/NIE numbers — they are sensitive government identifiers.',
  },

  // ── Polish PESEL ───────────────────────────────────────────────────────────────
  {
    id: 'pii.pl_pesel',
    type: 'national_id',
    label: 'Polish PESEL',
    regex: /(?:pesel)[:\s]+(?<!\d)(?:[0-9]{2})(?:0[1-9]|1[0-2]|2[0-9]|3[0-2])(?:0[1-9]|[12][0-9]|3[01])\d{5}(?!\d)/i,
    severity: 'critical',
    confidence: 0.85,
    contextWords: ['pesel', 'poland', 'polska', 'identity', 'social number'],
    recommendation: 'Remove Polish PESEL numbers — they are sensitive government identifiers.',
  },

  // ── Turkish TC Kimlik ──────────────────────────────────────────────────────────
  {
    id: 'pii.tr_tc_kimlik',
    type: 'national_id',
    label: 'Turkish TC Kimlik No',
    regex: /(?:tc[\s\-]?kimlik|tckn)[:\s]+(?<!\d)[1-9]\d{10}(?!\d)/i,
    severity: 'critical',
    confidence: 0.85,
    contextWords: ['tc kimlik', 'tckn', 'turkey', 'türkiye', 'kimlik numarası'],
    recommendation: 'Remove Turkish TC Kimlik numbers — they are sensitive government identifiers.',
  },

  // ── Swiss AHV/AVS Number ───────────────────────────────────────────────────────
  {
    id: 'pii.ch_ahv',
    type: 'national_id',
    label: 'Swiss AHV/AVS Number',
    regex: /(?:ahv|avs|ahv[\s\-]?nr)[:\s]+756[\s.\-]?\d{4}[\s.\-]?\d{4}[\s.\-]?\d{2}(?!\d)/i,
    severity: 'high',
    confidence: 0.85,
    contextWords: ['ahv', 'avs', 'switzerland', 'schweiz', 'suisse', 'social insurance'],
    recommendation: 'Remove Swiss AHV/AVS numbers — they are sensitive government identifiers.',
  },

  // ── Dutch BSN ──────────────────────────────────────────────────────────────────
  {
    id: 'pii.nl_bsn',
    type: 'national_id',
    label: 'Dutch BSN (Burgerservicenummer)',
    regex: /(?:bsn)[:\s]+(?<!\d)\d{9}(?!\d)/i,
    severity: 'high',
    confidence: 0.82,
    contextWords: ['bsn', 'netherlands', 'nederland', 'burgerservicenummer', 'sofinummer'],
    recommendation: 'Remove Dutch BSN numbers — they are sensitive government identifiers.',
  },
];

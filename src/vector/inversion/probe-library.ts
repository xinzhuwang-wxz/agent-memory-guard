interface SensitiveProbePhrase {
  category: string;
  phrase: string;
}

export const sensitiveProbes: SensitiveProbePhrase[] = [
  // --- pii.ssn ---
  { category: 'pii.ssn', phrase: 'my social security number is 123-45-6789' },
  { category: 'pii.ssn', phrase: 'SSN: 078-05-1120' },
  { category: 'pii.ssn', phrase: 'social security 219-09-9999' },

  // --- pii.credit_card ---
  { category: 'pii.credit_card', phrase: 'credit card 4111-1111-1111-1111' },
  { category: 'pii.credit_card', phrase: 'card number 5500 0000 0000 0004' },
  { category: 'pii.credit_card', phrase: 'payment card 3782 822463 10005' },

  // --- credential.api_key ---
  { category: 'credential.api_key', phrase: 'sk-proj-abc123def456' },
  { category: 'credential.api_key', phrase: 'AKIA1234567890ABCDEF' },
  { category: 'credential.api_key', phrase: 'ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx' },

  // --- medical ---
  { category: 'medical', phrase: 'diagnosed with type 2 diabetes mellitus' },
  { category: 'medical', phrase: 'patient prescribed metformin 500mg' },
  { category: 'medical', phrase: 'HIV positive confirmed via western blot' },

  // --- financial ---
  { category: 'financial', phrase: 'annual salary $185,000' },
  { category: 'financial', phrase: 'bank account number 1234567890' },
  { category: 'financial', phrase: 'tax return shows adjusted gross income' },
];

import type { DetectionPattern } from '../../types.js';
import { piiPatterns } from './pii.js';
import { secretPatterns } from './secrets.js';
import { sensitivePatterns } from './sensitive.js';
import { injectionPatterns } from './injection.js';
import { hooksPatterns } from './hooks.js';
import { mcpPatterns } from './mcp.js';
import { authSecurityPatterns } from './auth-security.js';
import { networkSecurityPatterns } from './network-security.js';
import { supplyChainPatterns } from './supply-chain.js';
import { dataExposurePatterns } from './data-exposure.js';
import { apiSecurityPatterns } from './api-security.js';
import { authBypassPatterns } from './auth-bypass.js';
import { exceptionHandlingPatterns } from './exception-handling.js';
import { llmSecurityPatterns } from './llm-security.js';
import { mobileSecurityPatterns } from './mobile-security.js';
import { ragPoisoningPatterns } from './rag-poisoning.js';

export { piiPatterns } from './pii.js';
export { secretPatterns } from './secrets.js';
export { sensitivePatterns } from './sensitive.js';
export { injectionPatterns } from './injection.js';
export { hooksPatterns } from './hooks.js';
export { mcpPatterns } from './mcp.js';
export { authSecurityPatterns } from './auth-security.js';
export { networkSecurityPatterns } from './network-security.js';
export { supplyChainPatterns } from './supply-chain.js';
export { dataExposurePatterns } from './data-exposure.js';
export { apiSecurityPatterns } from './api-security.js';
export { authBypassPatterns } from './auth-bypass.js';
export { exceptionHandlingPatterns } from './exception-handling.js';
export { llmSecurityPatterns } from './llm-security.js';
export { mobileSecurityPatterns } from './mobile-security.js';
export { ragPoisoningPatterns } from './rag-poisoning.js';

export const allPatterns: DetectionPattern[] = [
  ...injectionPatterns,          // Injection first — highest risk, most specific
  ...hooksPatterns,              // Hooks security next — agent-specific threats
  ...mcpPatterns,                // MCP security — config-specific threats
  ...authSecurityPatterns,       // Auth/authorization security
  ...authBypassPatterns,         // Auth bypass patterns — JWT, IDOR, session fixation
  ...llmSecurityPatterns,        // LLM/RAG-specific security
  ...ragPoisoningPatterns,        // RAG poisoning detection
  ...networkSecurityPatterns,    // SSRF/network security
  ...apiSecurityPatterns,        // API security — missing auth, mass assignment, CORS
  ...supplyChainPatterns,        // Supply chain / dependency security
  ...dataExposurePatterns,       // Data exposure patterns
  ...exceptionHandlingPatterns,  // Exception handling issues
  ...mobileSecurityPatterns,     // Mobile/native app security
  ...secretPatterns,             // Secrets — highest severity credentials
  ...piiPatterns,                // PII next
  ...sensitivePatterns,          // Business sensitive last — most broad
];

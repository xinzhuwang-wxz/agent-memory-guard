import type { PolicyConfig } from './engine.js';

export const PRESETS: Record<'strict' | 'balanced' | 'permissive', PolicyConfig> = {
  strict: {
    failOn: ['critical', 'high', 'medium'],
    minimumSeverity: 'low',
  },
  balanced: {
    failOn: ['critical', 'high'],
    minimumSeverity: 'medium',
  },
  permissive: {
    failOn: ['critical'],
    minimumSeverity: 'high',
  },
};

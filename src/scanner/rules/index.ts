import type { Rule } from '../types';
import { secretsRule } from './secrets';
import { rateLimitRule } from './rateLimit';
import { sqlInjectionRule } from './sqlInjection';
import { commandInjectionRule } from './commandInjection';
import { xssRule } from './xss';
import { insecureConfigRule } from './insecureConfig';
import { missingAuthRule } from './missingAuth';
import { authTokensRule } from './authTokens';
import { dataAccessRule } from './dataAccess';
import { inputValidationRule } from './inputValidation';
import { dependenciesRule } from './dependencies';
import { infraRule } from './infra';
import { mobileRule } from './mobile';
import { dataHandlingRule } from './dataHandling';

/**
 * Rule registry, in priority order. To add a rule: create a module exporting a `Rule`
 * with a unique id, then append it here.
 */
export const RULES: Rule[] = [
  secretsRule,
  rateLimitRule,
  sqlInjectionRule,
  commandInjectionRule,
  xssRule,
  insecureConfigRule,
  missingAuthRule,
  authTokensRule,
  dataAccessRule,
  inputValidationRule,
  dependenciesRule,
  infraRule,
  mobileRule,
  dataHandlingRule,
];

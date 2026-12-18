import type { HandoffCategory } from '../types.js';

export type VerificationResponseMode = 'confirm_only' | 'code_entry' | 'note';

export interface VerificationProviderPreset {
  category: HandoffCategory;
  label: string;
  shortLabel: string;
  targetApp: string;
  responseMode: VerificationResponseMode;
  supportsChallengeNumber: boolean;
  redactResponse: boolean;
  codePlaceholder?: string;
  defaultInstructions: string;
  mobileLaunchUrl?: string;
  badgeColor: string;
}

export const VERIFICATION_PRESETS: Record<
  HandoffCategory,
  VerificationProviderPreset
> = {
  github_mobile: {
    category: 'github_mobile',
    label: 'GitHub Mobile',
    shortLabel: 'GitHub',
    targetApp: 'GitHub Mobile App',
    responseMode: 'confirm_only',
    supportsChallengeNumber: true,
    redactResponse: false,
    defaultInstructions:
      'Open the GitHub Mobile app on your phone, match the 2-digit sign-in number shown on this card, approve the sign-in, then tap Done to resume the agent.',
    mobileLaunchUrl: 'github://',
    badgeColor: '#6e5494',
  },
  google_prompt: {
    category: 'google_prompt',
    label: 'Google Prompt',
    shortLabel: 'Google',
    targetApp: 'Google App / Gmail',
    responseMode: 'confirm_only',
    supportsChallengeNumber: true,
    redactResponse: false,
    defaultInstructions:
      'Open the Google or Gmail prompt on your phone, tap "Yes, it\'s me" and match the number shown here, then tap Done to resume the agent.',
    mobileLaunchUrl: 'googleapp://',
    badgeColor: '#4285f4',
  },
  apple_verify: {
    category: 'apple_verify',
    label: 'Apple Verification',
    shortLabel: 'Apple',
    targetApp: 'Apple Trusted Device',
    responseMode: 'code_entry',
    supportsChallengeNumber: false,
    redactResponse: true,
    codePlaceholder: '6-digit Apple verification code',
    defaultInstructions:
      'Tap "Allow" on your Apple trusted device popup, enter the 6-digit Apple verification code below (or tap Done if no code is needed), and the waiting session will continue.',
    badgeColor: '#a3aaae',
  },
  google_authenticator: {
    category: 'google_authenticator',
    label: 'Google Authenticator',
    shortLabel: 'GAuth',
    targetApp: 'Google Authenticator',
    responseMode: 'code_entry',
    supportsChallengeNumber: false,
    redactResponse: true,
    codePlaceholder: '6-digit TOTP code (e.g. 123456)',
    defaultInstructions:
      'Open Google Authenticator on your phone, copy the current 6-digit code for this account, paste it below, and tap Submit & Resume.',
    badgeColor: '#34a853',
  },
  facebook_verify: {
    category: 'facebook_verify',
    label: 'Facebook Verification',
    shortLabel: 'Facebook',
    targetApp: 'Facebook App',
    responseMode: 'code_entry',
    supportsChallengeNumber: false,
    redactResponse: true,
    codePlaceholder: 'Optional 6-digit code (leave blank if approved in-app)',
    defaultInstructions:
      'Open Facebook on your phone to approve the login notification (or enter the 2FA code below if requested), then tap Done & Resume.',
    mobileLaunchUrl: 'fb://',
    badgeColor: '#1877f2',
  },
  instagram_verify: {
    category: 'instagram_verify',
    label: 'Instagram Verification',
    shortLabel: 'Instagram',
    targetApp: 'Instagram App',
    responseMode: 'code_entry',
    supportsChallengeNumber: false,
    redactResponse: true,
    codePlaceholder: 'Optional 6-digit code (leave blank if "This Was Me" tapped)',
    defaultInstructions:
      'Open Instagram on your phone, confirm the login alert ("This Was Me") or paste the 6-digit security code below, then tap Done & Resume.',
    mobileLaunchUrl: 'instagram://',
    badgeColor: '#e1306c',
  },
  '2fa_code': {
    category: '2fa_code',
    label: '2FA / OTP Code',
    shortLabel: '2FA',
    targetApp: 'Authenticator / SMS',
    responseMode: 'code_entry',
    supportsChallengeNumber: false,
    redactResponse: true,
    codePlaceholder: 'Enter 6-digit code',
    defaultInstructions:
      'Enter the one-time verification code from your device below and tap Submit & Resume.',
    badgeColor: '#f59e0b',
  },
  oauth_login: {
    category: 'oauth_login',
    label: 'OAuth / Account Sign-In',
    shortLabel: 'OAuth',
    targetApp: 'Browser / Mobile App',
    responseMode: 'note',
    supportsChallengeNumber: false,
    redactResponse: false,
    defaultInstructions:
      'Complete the account sign-in or consent screen, then tap Done to resume the waiting session.',
    badgeColor: '#06b6d4',
  },
  approval: {
    category: 'approval',
    label: 'Action Approval',
    shortLabel: 'Approve',
    targetApp: 'AgAside Mobile',
    responseMode: 'note',
    supportsChallengeNumber: false,
    redactResponse: false,
    defaultInstructions:
      'Review the requested action and tap Approve or Reject to guide the waiting session.',
    badgeColor: '#10b981',
  },
  custom: {
    category: 'custom',
    label: 'Custom Verification',
    shortLabel: 'Custom',
    targetApp: 'Mobile Device',
    responseMode: 'note',
    supportsChallengeNumber: true,
    redactResponse: false,
    defaultInstructions:
      'Complete the requested manual step and tap Done to notify the waiting session.',
    badgeColor: '#8b5cf6',
  },
};

export function getVerificationPreset(
  category?: HandoffCategory,
): VerificationProviderPreset {
  if (category && category in VERIFICATION_PRESETS) {
    return VERIFICATION_PRESETS[category];
  }
  return VERIFICATION_PRESETS.custom;
}

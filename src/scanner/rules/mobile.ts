import { lineAt } from '../lex';
import type { AnalyzedFile, Rule, RuleHit } from '../types';
import { dedupe, matchAll } from './util';

const MASVS = { id: 'OWASP MASVS', label: 'Mobile Application Security Verification Standard' };
const TOKEN_KEY = /token|jwt|session|secret|password|passwd|api_?key|auth|credential|refresh|pin\b/i;

export const mobileRule: Rule = {
  id: 'LL-MOBILE-013',
  name: 'Mobile app configuration and storage',
  summary: 'Android manifests and network security config, iOS Info.plist, Capacitor/Ionic and Expo/React Native code: debuggable builds, cleartext HTTP, trusting user-installed certificates, exported components, risky WebView settings and tokens stored in unencrypted storage.',
  appliesTo: ['mobile', 'js', 'json', 'source'],
  kinds: {
    'debuggable': {
      title: 'Android app is debuggable',
      why: 'android:debuggable="true" lets anyone with the device attach a debugger, inspect memory and run code as the app, including reading its tokens and local data.',
      attackScenario: ['Someone gets the APK or a device with the app installed.', 'They attach a debugger to the running app.', 'They read tokens and private data or change app behaviour.'],
      fix: ['Remove android:debuggable from the manifest; build tools set it automatically for debug builds only.'],
      secureBehaviour: 'Release builds are not debuggable.',
      test: 'Check the release APK with `aapt dump badging` or apkanalyzer in CI.',
      verifyHint: 'Only a problem if this manifest is used for release builds.',
      references: [{ id: 'CWE-489', label: 'Active Debug Code' }, MASVS],
    },
    'cleartext-traffic': {
      title: 'Cleartext HTTP traffic allowed',
      why: 'The app is allowed to talk to servers over plain HTTP. On public Wi-Fi anyone on the network can read or change that traffic, including tokens and personal data.',
      attackScenario: ['A user is on a shared or hostile network.', 'An attacker intercepts the app\'s HTTP requests.', 'They steal session tokens or inject content.'],
      fix: ['Remove the global cleartext/arbitrary-loads exception and use HTTPS everywhere.', 'If one legacy host needs HTTP, allow only that domain (domain-config / NSExceptionDomains).'],
      secureBehaviour: 'All app traffic uses HTTPS; cleartext is only allowed for specific, documented hosts (e.g. local development).',
      test: 'Run the app through a proxy and confirm no request uses http://.',
      verifyHint: 'Ignore if limited to a debug build or to localhost for development.',
      references: [{ id: 'CWE-319', label: 'Cleartext Transmission of Sensitive Information' }, MASVS],
    },
    'user-certs-trusted': {
      title: 'App trusts user-installed certificates',
      why: 'Trusting user-added CA certificates lets anyone who can install a certificate on the device (or trick the user into it) intercept the app\'s HTTPS traffic.',
      attackScenario: ['An attacker convinces a user to install a profile/certificate, or controls a managed device.', 'They intercept the app\'s HTTPS traffic.', 'Tokens and data are exposed.'],
      fix: ['Only trust system certificates in release builds; keep user certificates inside <debug-overrides>.'],
      secureBehaviour: 'Release builds trust only system CAs (optionally with certificate pinning).',
      test: 'Inspect network_security_config for the release build.',
      verifyHint: 'Fine inside <debug-overrides>.',
      references: [{ id: 'CWE-295', label: 'Improper Certificate Validation' }, MASVS],
    },
    'allow-backup': {
      title: 'App data included in device backups',
      why: 'android:allowBackup="true" lets app data (including stored tokens) be copied off the device through backups.',
      attackScenario: ['Someone with brief access to an unlocked device or its backups extracts app data.', 'They read stored tokens or personal data.', 'They use the session elsewhere.'],
      fix: ['Set android:allowBackup="false", or use dataExtractionRules / fullBackupContent to exclude tokens and sensitive files.'],
      secureBehaviour: 'Sensitive app data is excluded from backups.',
      test: 'Review the backup rules for the release build.',
      verifyHint: 'Lower risk if tokens are stored in the Android Keystore / EncryptedSharedPreferences.',
      references: [{ id: 'CWE-530', label: 'Exposure of Backup File to an Unauthorized Control Sphere' }, MASVS],
    },
    'exported-component': {
      title: 'Exported Android component without a permission',
      why: 'This activity, service, receiver or provider is exported, so any other app on the device can start or query it. If it performs sensitive actions or returns data, other apps can abuse it.',
      attackScenario: ['A malicious app on the same device sends an intent to the exported component.', 'The component acts on it without checking who sent it.', 'Data is leaked or actions are performed on the user\'s behalf.'],
      fix: ['Set android:exported="false" unless other apps must use it.', 'If it must be exported, protect it with android:permission and validate all intent data.'],
      secureBehaviour: 'Only intended entry points are exported, and they validate their input.',
      test: 'Use `adb shell am start` / `content query` from another context to check the component rejects untrusted calls.',
      verifyHint: 'Deep-link activities and the launcher activity are exported on purpose; check what this one does.',
      references: [{ id: 'CWE-926', label: 'Improper Export of Android Application Components' }, MASVS],
    },
    'webview-unsafe': {
      title: 'Risky WebView configuration',
      why: 'The WebView allows any origin, file access across origins or a JavaScript bridge. If it ever loads attacker-controlled content, that content can reach local files or native app functions.',
      attackScenario: ['The WebView navigates to or embeds attacker-controlled content.', 'That content uses the bridge or file access.', 'It reads local data or calls native functions.'],
      fix: ['Restrict originWhitelist / allowNavigation to your own domains.', 'Disable file access from file URLs and universal access.', 'Only expose a JavaScript bridge to trusted, local content.'],
      secureBehaviour: 'The WebView loads only trusted origins and exposes no privileged APIs to remote content.',
      test: 'Add a test that navigation to an unknown origin is blocked.',
      verifyHint: 'Lower risk if the WebView only ever loads bundled local content.',
      references: [{ id: 'CWE-749', label: 'Exposed Dangerous Method or Function' }, MASVS],
    },
    'insecure-storage': {
      title: 'Token stored in unencrypted mobile storage',
      why: 'AsyncStorage, SharedPreferences, UserDefaults and Capacitor Preferences are plain files. Tokens stored there can be read from backups, rooted/jailbroken devices or by malware.',
      attackScenario: ['An attacker gets access to the app\'s files (backup, rooted device, malware).', 'They read the stored token.', 'They use the session from another device.'],
      fix: ['Store tokens with expo-secure-store, react-native-keychain, EncryptedSharedPreferences / Android Keystore or the iOS Keychain.'],
      secureBehaviour: 'Tokens and secrets are stored only in hardware-backed secure storage.',
      test: 'Add a test (or review) that the auth module only writes tokens via the secure storage wrapper.',
      verifyHint: 'Ignore if the stored value is not a credential.',
      references: [{ id: 'CWE-312', label: 'Cleartext Storage of Sensitive Information' }, MASVS],
    },
  },

  run(file: AnalyzedFile): RuleHit[] {
    const hits: RuleHit[] = [];
    const code = file.code;
    const name = file.path.split('/').pop()!;
    const push = (i: number, h: Omit<RuleHit, 'line'>) => hits.push({ ...h, line: lineAt(file, i) });
    const debugPath = /(?:^|\/)(?:debug|androidTest|test)\//.test(file.path);

    if (name === 'AndroidManifest.xml' && !debugPath) {
      for (const m of matchAll(/android:debuggable\s*=\s*"true"/g, code)) push(m.index, { kind: 'debuggable', severity: 'high', confidence: 'high', detail: 'The manifest sets android:debuggable="true".' });
      for (const m of matchAll(/android:usesCleartextTraffic\s*=\s*"true"/g, code)) push(m.index, { kind: 'cleartext-traffic', severity: 'medium', confidence: 'high', detail: 'The manifest allows cleartext HTTP for every host.' });
      for (const m of matchAll(/android:allowBackup\s*=\s*"true"/g, code)) push(m.index, { kind: 'allow-backup', severity: 'low', confidence: 'high', detail: 'App data can be included in device backups.' });
      for (const m of matchAll(/<(activity|activity-alias|service|receiver|provider)\b([^>]*)>/g, code)) {
        const [, tag, attrs] = m;
        if (!/android:exported\s*=\s*"true"/.test(attrs) || /android:(?:permission|readPermission|writePermission)\s*=/.test(attrs)) continue;
        const close = code.indexOf(`</${tag}>`, m.index);
        const body = close > 0 && !attrs.trim().endsWith('/') ? code.slice(m.index, close) : '';
        if (/android\.intent\.category\.LAUNCHER|android\.intent\.category\.BROWSABLE/.test(body)) continue; // launcher / deep links are meant to be public
        const label = attrs.match(/android:name\s*=\s*"([^"]+)"/)?.[1] ?? tag;
        push(m.index, { kind: 'exported-component', severity: tag === 'provider' ? 'high' : 'medium', confidence: 'low', detail: `${tag} ${label} is exported without a permission.` });
      }
    }
    if (/network_security_config\.xml$/.test(name) && !debugPath) {
      const release = code.replace(/<debug-overrides>[\s\S]*?<\/debug-overrides>/g, (s) => s.replace(/[^\n]/g, ' '));
      for (const m of matchAll(/<base-config[^>]*cleartextTrafficPermitted\s*=\s*"true"/g, release)) push(m.index, { kind: 'cleartext-traffic', severity: 'medium', confidence: 'high', detail: 'The base network config permits cleartext HTTP to every host.' });
      for (const m of matchAll(/<certificates\s+src\s*=\s*"user"/g, release)) push(m.index, { kind: 'user-certs-trusted', severity: 'medium', confidence: 'high', detail: 'User-installed CA certificates are trusted outside debug-overrides.' });
    }
    if (/\.plist$/.test(name))
      for (const m of matchAll(/<key>\s*(NSAllowsArbitraryLoads(?:InWebContent|ForMedia)?)\s*<\/key>\s*<true\s*\/>/g, code))
        push(m.index, { kind: 'cleartext-traffic', severity: m[1] === 'NSAllowsArbitraryLoads' ? 'medium' : 'low', confidence: 'high', detail: `${m[1]} disables App Transport Security.` });

    if (/^capacitor\.config\.(?:json|[cm]?[jt]s)$/.test(name)) {
      for (const m of matchAll(/["']?cleartext["']?\s*:\s*true/g, code)) push(m.index, { kind: 'cleartext-traffic', severity: 'medium', confidence: 'high', detail: 'Capacitor allows cleartext HTTP.' });
      for (const m of matchAll(/["']?androidScheme["']?\s*:\s*["']http["']/g, code)) push(m.index, { kind: 'cleartext-traffic', severity: 'low', confidence: 'high', detail: 'The Android web view is served over http.' });
      for (const m of matchAll(/["']?allowNavigation["']?\s*:\s*\[[^\]]*["']\*["']/g, code)) push(m.index, { kind: 'webview-unsafe', severity: 'medium', confidence: 'high', detail: 'allowNavigation lets the web view navigate to any site.' });
    }

    if (file.kind === 'js') {
      for (const m of matchAll(/originWhitelist\s*=\s*\{\s*\[\s*['"]\*['"]\s*\]\s*\}/g, code)) push(m.index, { kind: 'webview-unsafe', severity: 'medium', confidence: 'medium', detail: 'The WebView accepts any origin.' });
      for (const m of matchAll(/allow(?:UniversalAccessFromFileURLs|FileAccessFromFileURLs)\s*=\s*\{\s*true\s*\}/g, code)) push(m.index, { kind: 'webview-unsafe', severity: 'high', confidence: 'high', detail: `${m[0].split('=')[0].trim()} lets local file content read other files and origins.` });
      for (const m of matchAll(/\b(AsyncStorage|Preferences|Storage|MMKV|storage)\s*\.\s*(?:setItem|set|setString)\s*\(\s*(?:\{\s*key\s*:\s*)?(['"`])([^'"`]+)\2/g, code)) {
        if (!TOKEN_KEY.test(m[3])) continue;
        if (m[1] === 'Storage' || m[1] === 'storage') if (!/@capacitor\/storage|react-native-mmkv/.test(file.content)) continue;
        if (m[1] === 'Preferences' && !/@capacitor\/preferences/.test(file.content)) continue;
        push(m.index, { kind: 'insecure-storage', severity: 'medium', confidence: 'high', detail: `"${m[3]}" is written to ${m[1]}, which is not encrypted.` });
      }
    }
    if (file.kind === 'source') {
      for (const m of matchAll(/\.addJavascriptInterface\s*\(/g, code)) push(m.index, { kind: 'webview-unsafe', severity: 'medium', confidence: 'medium', detail: 'A native object is exposed to JavaScript running in a WebView.' });
      for (const m of matchAll(/\.setAllow(?:UniversalAccessFromFileURLs|FileAccessFromFileURLs)\s*\(\s*true\s*\)/g, code)) push(m.index, { kind: 'webview-unsafe', severity: 'high', confidence: 'high', detail: 'File URLs can read other files and origins.' });
      for (const m of matchAll(/(?:\.putString|\.edit\(\)\s*\.putString|UserDefaults\.standard\.set|defaults\.set|prefs\.setString)\s*\(([^)\n]*)/g, code)) {
        if (!TOKEN_KEY.test(m[1])) continue;
        push(m.index, { kind: 'insecure-storage', severity: 'medium', confidence: 'medium', detail: 'A token-like value is written to SharedPreferences / UserDefaults.' });
      }
    }
    return dedupe(hits);
  },
};

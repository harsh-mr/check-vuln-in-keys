/**
 * Removes C0/C1 control characters (keeping tab) from untrusted text such as SSH
 * banners, server-advertised algorithm names, or repository file content, so it
 * cannot inject ANSI/OSC terminal escape sequences when printed by the CLI.
 *
 * Browser-safe: no Node.js imports.
 */
export function stripControlChars(text: string): string {
  return text.replace(/[\u0000-\u0008\u000A-\u001F\u007F-\u009F]/g, '');
}

// Strips control characters (escape sequences included) so model text cannot drive the terminal.
export function plain(text: string): string {
  return text.replace(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f]/g, "");
}

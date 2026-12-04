// Strips control characters (escape sequences included), bidi overrides and zero-width characters,
// so model text cannot drive or disguise anything in the terminal. Newlines stay; tabs become spaces.
export function plain(text: string): string {
  return text
    .replace(/\t/g, " ")
    .replace(/[\u0000-\u0009\u000b-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]/g, "");
}

// Plain text on one line, for fields printed one per line.
export function oneLine(text: string): string {
  return plain(text).replace(/\s*\n\s*/g, " ");
}

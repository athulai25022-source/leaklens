// safe: plain text rendering, no findings expected
export function SafeText({ text }: { text: string }) {
  return <p className="whitespace-pre-wrap">{text}</p>;
}

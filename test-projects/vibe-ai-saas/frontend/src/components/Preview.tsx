import { marked } from 'marked';

export function Preview({ markdown }: { markdown: string }) {
  return <article dangerouslySetInnerHTML={{ __html: marked(markdown) }} />;
}

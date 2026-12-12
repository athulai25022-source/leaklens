import { marked } from 'marked';

export function Markdown({ source }: { source: string }) {
  return <article className="prose" dangerouslySetInnerHTML={{ __html: marked(source) }} />;
}

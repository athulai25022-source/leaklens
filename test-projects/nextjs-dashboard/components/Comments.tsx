'use client';
import { useEffect, useRef } from 'react';
import DOMPurify from 'dompurify';

export function Comments({ html, latest }: { html: string; latest: string }) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    // SAFE: sanitized
    if (ref.current) ref.current.innerHTML = DOMPurify.sanitize(html);
    // UNSAFE: raw user content
    document.getElementById('latest')!.insertAdjacentHTML('beforeend', latest);
  }, [html, latest]);
  return <div ref={ref} />;
}

export function SearchBanner() {
  const q = new URLSearchParams(location.search).get('q');
  document.write('<h2>Results for ' + q + '</h2>');
  return null;
}

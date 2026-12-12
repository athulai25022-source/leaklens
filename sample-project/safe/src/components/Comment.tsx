import DOMPurify from 'dompurify';

export function Comment({ comment }: { comment: { body: string; html: string } }) {
  return (
    <div className="comment">
      <p>{comment.body}</p>
      <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(comment.html) }} />
    </div>
  );
}

export function showMessage(msg: string) {
  document.getElementById('banner')!.textContent = msg;
  document.getElementById('list')!.innerHTML = '';
}

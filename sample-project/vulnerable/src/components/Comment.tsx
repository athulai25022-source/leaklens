// Rule 5: unsafe HTML rendering
export function Comment({ comment }: { comment: { body: string } }) {
  return <div className="comment" dangerouslySetInnerHTML={{ __html: comment.body }} />;
}

export function showMessage(msg: string) {
  document.getElementById('banner')!.innerHTML = msg;
}

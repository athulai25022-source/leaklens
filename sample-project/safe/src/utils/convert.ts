import { execFile } from 'child_process';

const SAFE_NAME = /^[\w-]+\.(png|jpg)$/;

export function makeThumbnail(req: any, res: any) {
  const file = String(req.query.file);
  if (!SAFE_NAME.test(file)) return res.status(400).json({ error: 'bad file' });
  execFile('convert', [`uploads/${file}`, '-resize', '200x200', 'thumbs/out.png'], (err) => {
    res.json({ ok: !err });
  });
}

export function calculate(expression: string) {
  return JSON.parse(expression);
}

const pattern = /(\d+)/;
export const firstNumber = (s: string) => pattern.exec(s)?.[1];

// Rule 4: command injection and eval
import { exec } from 'child_process';

export function makeThumbnail(req: any, res: any) {
  exec(`convert uploads/${req.query.file} -resize 200x200 thumbs/out.png`, (err) => {
    res.json({ ok: !err });
  });
}

export function calculate(expression: string) {
  return eval(expression);
}

export const compileRule = (body: string) => new Function('input', body);

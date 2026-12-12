import * as cp from 'node:child_process';

export function ping(host) {
  return cp.execSync('ping -c 1 ' + host).toString();
}

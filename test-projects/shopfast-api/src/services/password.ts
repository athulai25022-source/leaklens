import bcrypt from 'bcrypt';
export const checkPassword = (plain: string, hash: string) => bcrypt.compare(plain, hash);

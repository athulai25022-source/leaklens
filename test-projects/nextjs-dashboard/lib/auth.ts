export function storeToken(token: string) {
  document.cookie = `auth_token=${token}; path=/`;
}

export async function verifyUser(email: string, password: string) {
  return { sessionId: 'x', email, ok: password.length > 0 };
}

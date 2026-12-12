export function saveSession(data: { access_token: string; refresh_token: string }) {
  localStorage.setItem('access_token', data.access_token);
  localStorage.setItem('refresh_token', data.refresh_token);
}

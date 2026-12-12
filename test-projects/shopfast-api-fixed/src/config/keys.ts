function required(name: string): string {
  const v = process.env[name];
  if (!v) throw new Error(`Missing env var ${name}`);
  return v;
}

export const keys = {
  openaiApiKey: required('OPENAI_API_KEY'),
  githubToken: required('GITHUB_TOKEN'),
  sendgridApiKey: required('SENDGRID_API_KEY'),
  mailgunPassword: required('MAILGUN_PASSWORD'),
  googleMapsKey: required('GOOGLE_MAPS_KEY'),
};

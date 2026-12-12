// Secrets come from the environment, never from source.
function required(name: string): string {
  const value = process.env[name];
  if (!value) throw new Error(`Missing environment variable ${name}`);
  return value;
}

export const config = {
  stripeSecretKey: required('STRIPE_SECRET_KEY'),
  awsAccessKeyId: required('AWS_ACCESS_KEY_ID'),
  dbPassword: required('DB_PASSWORD'),
  passwordMinLength: 12,
  passwordField: 'password',
};

export const PRIVATE_KEY = required('PRIVATE_KEY');

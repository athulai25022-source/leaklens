import Stripe from 'stripe';
// FAKE key (same value as config/prod.yaml)
const stripe = new Stripe('sk_test_51FAKEplatformA1b2C3d4E5f6G7h8');
export default stripe;

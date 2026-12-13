export const mongoOptions = {
  user: process.env.MONGODB_ROLE,
  tls: true,
  tlsAllowInvalidCertificates: false
};
